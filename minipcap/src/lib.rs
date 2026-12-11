//! Minimal streaming parser for classic libpcap files.
//!
//! The caller owns all I/O. [`PcapReader`] keeps an internal [`Buffer`]; the
//! caller writes file bytes into it (via [`PcapReader::space`] +
//! [`PcapReader::commit`], or the [`Write`] impl), then drains complete
//! packets with [`PcapReader::next_packet`]:
//!
//! ```
//! # use std::io::Read;
//! # use minipcap::PcapReader;
//! # fn run(mut file: impl Read) -> Result<(), Box<dyn std::error::Error>> {
//! let mut reader = PcapReader::new(1 << 20)?;
//! loop {
//!     let n = file.read(reader.space())?;
//!     if n == 0 {
//!         break;
//!     }
//!     reader.commit(n);
//!     while let Some(pkt) = reader.next_packet()? {
//!         println!("{} bytes", pkt.data().len());
//!     }
//! }
//! reader.finish()?; // errors if the file ended mid-header or mid-packet
//! # Ok(())
//! # }
//! ```
//!
//! pcapng is not supported.

pub mod circular2;
pub mod linktype;

use std::io::Write;

pub use circular2::Buffer;

/// Length of the pcap global (file) header.
pub const GLOBAL_HEADER_LEN: usize = 24;
/// Length of a pcap per-packet record header.
pub const PACKET_HEADER_LEN: usize = 16;
/// Smallest buffer capacity [`PcapReader`] accepts: the global header plus one
/// packet header must fit.
pub const MIN_CAPACITY: usize = GLOBAL_HEADER_LEN + PACKET_HEADER_LEN;

const MAGIC_USEC: u32 = 0xa1b2_c3d4;
const MAGIC_NSEC: u32 = 0xa1b2_3c4d;
const MAGIC_PCAPNG: u32 = 0x0a0d_0d0a;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("not a pcap file (magic {0:#010x})")]
    BadMagic(u32),
    #[error("pcapng files are not supported")]
    UnsupportedPcapng,
    #[error("buffer capacity {capacity} is below the minimum of {minimum}")]
    BufferTooSmall { capacity: usize, minimum: usize },
    #[error("packet record needs {needed} bytes but buffer capacity is {capacity}")]
    PacketTooLarge { needed: usize, capacity: usize },
    #[error("unexpected EOF in global header ({have} of {GLOBAL_HEADER_LEN} bytes)")]
    TruncatedHeader { have: usize },
    #[error("unexpected EOF with {leftover} bytes of an incomplete packet record")]
    UnexpectedEof { leftover: usize },
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Byte order of the multi-byte fields in a pcap file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteOrder {
    Little,
    Big,
}

impl ByteOrder {
    fn u32(self, b: &[u8]) -> u32 {
        let b: [u8; 4] = b[..4].try_into().unwrap();
        match self {
            ByteOrder::Little => u32::from_le_bytes(b),
            ByteOrder::Big => u32::from_be_bytes(b),
        }
    }

    fn u16(self, b: &[u8]) -> u16 {
        let b: [u8; 2] = b[..2].try_into().unwrap();
        match self {
            ByteOrder::Little => u16::from_le_bytes(b),
            ByteOrder::Big => u16::from_be_bytes(b),
        }
    }
}

/// Unit of [`PacketHeader::ts_frac`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TsPrecision {
    Micro,
    Nano,
}

/// pcap global (file) header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalHeader {
    pub byte_order: ByteOrder,
    pub ts_precision: TsPrecision,
    pub version_major: u16,
    pub version_minor: u16,
    pub thiszone: i32,
    pub sigfigs: u32,
    pub snaplen: u32,
    /// Raw link type field, including the FCS bits in the upper bits. See
    /// [`GlobalHeader::link_type`] and [`GlobalHeader::fcs_len`].
    pub linktype: u32,
}

impl GlobalHeader {
    /// Parse a global header. `buf` must hold at least [`GLOBAL_HEADER_LEN`]
    /// bytes.
    pub fn parse(buf: &[u8]) -> Result<GlobalHeader> {
        assert!(
            buf.len() >= GLOBAL_HEADER_LEN,
            "buffer too short for global header"
        );
        let magic = ByteOrder::Little.u32(buf);
        let (byte_order, ts_precision) = match magic {
            MAGIC_USEC => (ByteOrder::Little, TsPrecision::Micro),
            MAGIC_NSEC => (ByteOrder::Little, TsPrecision::Nano),
            m if m.swap_bytes() == MAGIC_USEC => (ByteOrder::Big, TsPrecision::Micro),
            m if m.swap_bytes() == MAGIC_NSEC => (ByteOrder::Big, TsPrecision::Nano),
            MAGIC_PCAPNG => return Err(Error::UnsupportedPcapng),
            m => return Err(Error::BadMagic(m)),
        };
        let o = byte_order;
        Ok(GlobalHeader {
            byte_order,
            ts_precision,
            version_major: o.u16(&buf[4..]),
            version_minor: o.u16(&buf[6..]),
            thiszone: o.u32(&buf[8..]) as i32,
            sigfigs: o.u32(&buf[12..]),
            snaplen: o.u32(&buf[16..]),
            linktype: o.u32(&buf[20..]),
        })
    }

    /// Link type, the lower 16 bits of `linktype`. Compare against the
    /// constants in [`linktype`](crate::linktype).
    pub fn link_type(&self) -> u16 {
        self.linktype as u16
    }

    /// Length in bytes of the FCS appended to each packet, if the file
    /// declares one.
    pub fn fcs_len(&self) -> Option<u8> {
        // libpcap LT_FCS_LENGTH_PRESENT / LT_FCS_LENGTH: bit 26 flags the
        // 4-bit length in bits 28..32, in units of 16 bits
        if self.linktype & 0x0400_0000 != 0 {
            Some((self.linktype >> 28) as u8 * 2)
        } else {
            None
        }
    }
}

/// pcap per-packet record header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketHeader {
    pub ts_sec: u32,
    /// Sub-second timestamp, in units given by `ts_precision`.
    pub ts_frac: u32,
    /// Number of bytes captured (length of the packet data in the file).
    pub caplen: u32,
    /// Original length of the packet on the wire.
    pub origlen: u32,
    /// Copied from the global header.
    pub ts_precision: TsPrecision,
}

impl PacketHeader {
    /// Parse a packet record header. `buf` must hold at least
    /// [`PACKET_HEADER_LEN`] bytes.
    pub fn parse(buf: &[u8], global: &GlobalHeader) -> PacketHeader {
        assert!(
            buf.len() >= PACKET_HEADER_LEN,
            "buffer too short for packet header"
        );
        let o = global.byte_order;
        PacketHeader {
            ts_sec: o.u32(buf),
            ts_frac: o.u32(&buf[4..]),
            caplen: o.u32(&buf[8..]),
            origlen: o.u32(&buf[12..]),
            ts_precision: global.ts_precision,
        }
    }

    /// Timestamp in nanoseconds since the Unix epoch.
    pub fn timestamp_ns(&self) -> u64 {
        let frac_ns = match self.ts_precision {
            TsPrecision::Micro => self.ts_frac as u64 * 1_000,
            TsPrecision::Nano => self.ts_frac as u64,
        };
        self.ts_sec as u64 * 1_000_000_000 + frac_ns
    }

    /// Total record length: header plus captured data.
    fn record_len(&self) -> usize {
        PACKET_HEADER_LEN.saturating_add(self.caplen as usize)
    }
}

/// A packet borrowed from a [`PcapReader`]'s buffer.
///
/// Dropping the packet consumes its record from the reader. If the packet is
/// leaked (e.g. with [`std::mem::forget`]) the record is not consumed and the
/// next call to [`PcapReader::next_packet`] returns the same packet again.
pub struct Packet<'a> {
    buf: &'a mut Buffer,
    pub header: PacketHeader,
}

impl Packet<'_> {
    /// Captured packet bytes (`header.caplen` bytes).
    pub fn data(&self) -> &[u8] {
        &self.buf.data()[PACKET_HEADER_LEN..self.header.record_len()]
    }
}

impl Drop for Packet<'_> {
    fn drop(&mut self) {
        self.buf.consume(self.header.record_len());
    }
}

impl std::fmt::Debug for Packet<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Packet")
            .field("header", &self.header)
            .field("data_len", &self.data().len())
            .finish()
    }
}

/// Streaming pcap reader over a caller-filled buffer. See the
/// [crate docs](crate) for usage.
#[derive(Debug)]
pub struct PcapReader {
    buf: Buffer,
    header: Option<GlobalHeader>,
}

impl PcapReader {
    /// Create a reader with a new internal buffer of `capacity` bytes. The
    /// capacity bounds the largest packet record that can be read.
    pub fn new(capacity: usize) -> Result<PcapReader> {
        Self::new_with_buffer(Buffer::with_capacity(capacity))
    }

    /// Create a reader that uses `buf` as its internal buffer.
    ///
    /// Any unread data already in `buf` (i.e. [`Buffer::data`]) is kept and
    /// treated as the start of the pcap stream, beginning with the global
    /// header. Call [`Buffer::reset`] first to reuse only the allocation.
    pub fn new_with_buffer(buf: Buffer) -> Result<PcapReader> {
        if buf.capacity() < MIN_CAPACITY {
            return Err(Error::BufferTooSmall {
                capacity: buf.capacity(),
                minimum: MIN_CAPACITY,
            });
        }
        Ok(PcapReader { buf, header: None })
    }

    /// Recover the internal buffer, including any unread data.
    pub fn into_buffer(self) -> Buffer {
        self.buf
    }

    /// The global header, once it has been read by
    /// [`next_packet`](Self::next_packet).
    pub fn header(&self) -> Option<&GlobalHeader> {
        self.header.as_ref()
    }

    /// Free space in the internal buffer to write file data into. Call
    /// [`commit`](Self::commit) with the number of bytes written.
    ///
    /// After [`next_packet`](Self::next_packet) returns `Ok(None)` this is
    /// never empty, so a zero-length read into it always means EOF.
    pub fn space(&mut self) -> &mut [u8] {
        self.buf.space()
    }

    /// Mark `n` bytes written into [`space`](Self::space) as available.
    ///
    /// # Panics
    ///
    /// Panics if `n` exceeds the length of [`space`](Self::space).
    pub fn commit(&mut self, n: usize) {
        self.buf.fill(n);
    }

    /// Read the global header if it has not been read yet. Returns `Ok(None)`
    /// if more data is needed.
    ///
    /// Calling this is optional, since [`next_packet`](Self::next_packet)
    /// reads the header itself. Use it to inspect the header (e.g. the link
    /// type) before the first packet is returned.
    pub fn read_header(&mut self) -> Result<Option<&GlobalHeader>> {
        if self.header.is_none() {
            if !self.need(GLOBAL_HEADER_LEN)? {
                return Ok(None);
            }
            let h = GlobalHeader::parse(self.buf.data())?;
            self.buf.consume(GLOBAL_HEADER_LEN);
            self.header = Some(h);
        }
        Ok(self.header.as_ref())
    }

    /// Return the next complete packet in the buffer, or `Ok(None)` if more
    /// data is needed.
    ///
    /// The first call also reads the global header. When returning `Ok(None)`
    /// the buffer is shifted if needed so the rest of the pending record will
    /// fit; if it cannot fit at all, returns [`Error::PacketTooLarge`].
    pub fn next_packet(&mut self) -> Result<Option<Packet<'_>>> {
        let Some(&global) = self.read_header()? else {
            return Ok(None);
        };

        if !self.need(PACKET_HEADER_LEN)? {
            return Ok(None);
        }
        let header = PacketHeader::parse(self.buf.data(), &global);
        if !self.need(header.record_len())? {
            return Ok(None);
        }
        Ok(Some(Packet {
            buf: &mut self.buf,
            header,
        }))
    }

    /// Returns `Ok(true)` if `len` bytes are available. Otherwise makes room
    /// for them and returns `Ok(false)`.
    fn need(&mut self, len: usize) -> Result<bool> {
        let avail = self.buf.available_data();
        if avail >= len {
            return Ok(true);
        }
        self.buf
            .shift_if_needed(len - avail)
            .map_err(|needed| Error::PacketTooLarge {
                needed,
                capacity: self.buf.capacity(),
            })?;
        debug_assert!(self.buf.available_space() > 0);
        Ok(false)
    }

    /// Whether EOF at this point would be a clean end of file: the global
    /// header has been read and no partial packet record is buffered.
    ///
    /// Only meaningful after [`next_packet`](Self::next_packet) has returned
    /// `Ok(None)`.
    pub fn eof_expected(&self) -> bool {
        self.header.is_some() && self.buf.empty()
    }

    /// Finish reading at EOF. Returns the internal buffer if the file ended
    /// cleanly, or an error describing the truncation.
    ///
    /// Call after [`next_packet`](Self::next_packet) has returned `Ok(None)`.
    /// See [`finish_reset`](Self::finish_reset) to keep the reader instead.
    pub fn finish(self) -> Result<Buffer> {
        self.check_eof()?;
        Ok(self.buf)
    }

    /// Like [`finish`](Self::finish), but [`reset`](Self::reset)s the reader
    /// for the next file instead of consuming it. The reader is reset whether
    /// or not an error is returned.
    pub fn finish_reset(&mut self) -> Result<()> {
        let result = self.check_eof();
        self.reset();
        result
    }

    /// Reset the reader to read a new file: discards all buffered data and
    /// the parsed global header. The buffer allocation is kept.
    pub fn reset(&mut self) {
        self.buf.reset();
        self.header = None;
    }

    fn check_eof(&self) -> Result<()> {
        if self.header.is_none() {
            Err(Error::TruncatedHeader {
                have: self.buf.available_data(),
            })
        } else if !self.buf.empty() {
            Err(Error::UnexpectedEof {
                leftover: self.buf.available_data(),
            })
        } else {
            Ok(())
        }
    }
}

impl Write for PcapReader {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buf.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Zero-copy pcap parser over a complete in-memory file.
///
/// Packets borrow directly from the input slice, so no buffer is needed.
/// Errors match [`PcapReader`]: call [`finish`](Self::finish) after
/// [`next_packet`](Self::next_packet) returns `Ok(None)` to detect truncation.
///
/// ```
/// # use minipcap::SliceReader;
/// # fn run(file: &[u8]) -> minipcap::Result<()> {
/// let mut reader = SliceReader::new(file);
/// while let Some((header, data)) = reader.next_packet()? {
///     println!("{} bytes at {}", data.len(), header.ts_sec);
/// }
/// reader.finish()?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct SliceReader<'a> {
    data: &'a [u8],
    header: Option<GlobalHeader>,
}

impl<'a> SliceReader<'a> {
    pub fn new(data: &'a [u8]) -> SliceReader<'a> {
        SliceReader { data, header: None }
    }

    /// The global header, once it has been read.
    pub fn header(&self) -> Option<&GlobalHeader> {
        self.header.as_ref()
    }

    /// Read the global header if it has not been read yet. Returns `Ok(None)`
    /// if the input is shorter than a global header.
    pub fn read_header(&mut self) -> Result<Option<&GlobalHeader>> {
        if self.header.is_none() {
            if self.data.len() < GLOBAL_HEADER_LEN {
                return Ok(None);
            }
            let h = GlobalHeader::parse(self.data)?;
            self.data = &self.data[GLOBAL_HEADER_LEN..];
            self.header = Some(h);
        }
        Ok(self.header.as_ref())
    }

    /// Return the next packet, or `Ok(None)` at the end of the input
    /// (including when the remaining bytes are an incomplete record).
    pub fn next_packet(&mut self) -> Result<Option<(PacketHeader, &'a [u8])>> {
        let Some(&global) = self.read_header()? else {
            return Ok(None);
        };
        if self.data.len() < PACKET_HEADER_LEN {
            return Ok(None);
        }
        let header = PacketHeader::parse(self.data, &global);
        let record_len = header.record_len();
        if self.data.len() < record_len {
            return Ok(None);
        }
        let data = &self.data[PACKET_HEADER_LEN..record_len];
        self.data = &self.data[record_len..];
        Ok(Some((header, data)))
    }

    /// Check that the input ended cleanly. Call after
    /// [`next_packet`](Self::next_packet) has returned `Ok(None)`.
    pub fn finish(&self) -> Result<()> {
        if self.header.is_none() {
            Err(Error::TruncatedHeader {
                have: self.data.len(),
            })
        } else if !self.data.is_empty() {
            Err(Error::UnexpectedEof {
                leftover: self.data.len(),
            })
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    struct Pkt {
        ts_sec: u32,
        ts_frac: u32,
        origlen: u32,
        data: Vec<u8>,
    }

    fn pkt(ts_sec: u32, data: &[u8]) -> Pkt {
        Pkt {
            ts_sec,
            ts_frac: ts_sec * 10,
            origlen: data.len() as u32 + 4,
            data: data.to_vec(),
        }
    }

    fn build(magic: u32, big: bool, linktype: u32, pkts: &[Pkt]) -> Vec<u8> {
        let w32 = |v: &mut Vec<u8>, x: u32| {
            v.extend(if big {
                x.to_be_bytes()
            } else {
                x.to_le_bytes()
            })
        };
        let w16 = |v: &mut Vec<u8>, x: u16| {
            v.extend(if big {
                x.to_be_bytes()
            } else {
                x.to_le_bytes()
            })
        };
        let mut v = Vec::new();
        w32(&mut v, magic);
        w16(&mut v, 2);
        w16(&mut v, 4);
        w32(&mut v, (-3600i32) as u32);
        w32(&mut v, 0);
        w32(&mut v, 65535);
        w32(&mut v, linktype);
        for p in pkts {
            w32(&mut v, p.ts_sec);
            w32(&mut v, p.ts_frac);
            w32(&mut v, p.data.len() as u32);
            w32(&mut v, p.origlen);
            v.extend(&p.data);
        }
        v
    }

    fn sample() -> Vec<Pkt> {
        vec![
            pkt(1, b"hello"),
            pkt(2, b""),
            pkt(3, &[0xaa; 100]),
            pkt(4, b"world!"),
        ]
    }

    /// Drive the reader with reads of at most `chunk` bytes; collect
    /// (header, data) pairs and the finish result.
    fn run(
        file: &[u8],
        capacity: usize,
        chunk: usize,
    ) -> (Vec<(PacketHeader, Vec<u8>)>, Result<Buffer>) {
        let mut src = file;
        let mut r = PcapReader::new(capacity).unwrap();
        let mut out = Vec::new();
        loop {
            let space = r.space();
            let lim = space.len().min(chunk);
            let n = src.read(&mut space[..lim]).unwrap();
            if n == 0 {
                break;
            }
            r.commit(n);
            while let Some(p) = r.next_packet().unwrap() {
                out.push((p.header, p.data().to_vec()));
            }
        }
        (out, r.finish())
    }

    fn check(out: &[(PacketHeader, Vec<u8>)], pkts: &[Pkt], prec: TsPrecision) {
        assert_eq!(out.len(), pkts.len());
        for ((h, d), p) in out.iter().zip(pkts) {
            assert_eq!(h.ts_sec, p.ts_sec);
            assert_eq!(h.ts_frac, p.ts_frac);
            assert_eq!(h.caplen as usize, p.data.len());
            assert_eq!(h.origlen, p.origlen);
            assert_eq!(h.ts_precision, prec);
            assert_eq!(d, &p.data);
        }
    }

    #[test]
    fn all_chunk_sizes() {
        let pkts = sample();
        let file = build(MAGIC_USEC, false, 1, &pkts);
        for capacity in [MIN_CAPACITY + 100, 200, 1000, file.len()] {
            for chunk in [1, 2, 7, 16, 23, 24, 25, 64, usize::MAX] {
                let (out, fin) = run(&file, capacity, chunk);
                check(&out, &pkts, TsPrecision::Micro);
                assert!(fin.is_ok(), "capacity {capacity} chunk {chunk}");
            }
        }
    }

    #[test]
    fn global_header_fields() {
        let mut r = PcapReader::new(64).unwrap();
        assert!(r.header().is_none());
        r.write_all(&build(MAGIC_NSEC, true, 0x2400_0001, &[]))
            .unwrap();
        assert!(r.next_packet().unwrap().is_none());
        let h = *r.header().unwrap();
        assert_eq!(h.byte_order, ByteOrder::Big);
        assert_eq!(h.ts_precision, TsPrecision::Nano);
        assert_eq!((h.version_major, h.version_minor), (2, 4));
        assert_eq!(h.thiszone, -3600);
        assert_eq!(h.snaplen, 65535);
        assert_eq!(h.link_type(), 1);
        assert_eq!(h.fcs_len(), Some(4));
        assert!(r.eof_expected());
    }

    #[test]
    fn read_header_before_packets() {
        let file = build(MAGIC_USEC, false, 101, &[pkt(1, b"abc")]);
        let mut r = PcapReader::new(64).unwrap();
        r.write_all(&file[..20]).unwrap();
        assert!(r.read_header().unwrap().is_none());
        r.write_all(&file[20..]).unwrap();
        assert_eq!(r.read_header().unwrap().unwrap().link_type(), 101);
        // idempotent; does not consume packet data
        assert_eq!(r.read_header().unwrap().unwrap().link_type(), 101);
        assert_eq!(r.next_packet().unwrap().unwrap().data(), b"abc");
        assert!(r.next_packet().unwrap().is_none());
        assert!(r.eof_expected());
    }

    #[test]
    fn reset_reads_new_file() {
        let a = build(MAGIC_USEC, false, 1, &[pkt(1, b"abc"), pkt(2, b"de")]);
        let b = build(MAGIC_NSEC, true, 101, &[pkt(3, b"xyz")]);
        let mut r = PcapReader::new(128).unwrap();
        // leave file `a` half-read with a pending partial packet
        r.write_all(&a[..a.len() - 1]).unwrap();
        assert_eq!(r.next_packet().unwrap().unwrap().data(), b"abc");
        assert!(r.next_packet().unwrap().is_none());
        r.reset();
        assert!(r.header().is_none());
        assert!(!r.eof_expected());
        r.write_all(&b).unwrap();
        let p = r.next_packet().unwrap().unwrap();
        assert_eq!(p.header.ts_precision, TsPrecision::Nano);
        assert_eq!(p.data(), b"xyz");
        drop(p);
        assert_eq!(r.header().unwrap().link_type(), linktype::RAW);
    }

    #[test]
    fn finish_reset_ok_and_err() {
        let a = build(MAGIC_USEC, false, 1, &[pkt(1, b"abc")]);
        let mut r = PcapReader::new(128).unwrap();
        r.write_all(&a).unwrap();
        while r.next_packet().unwrap().is_some() {}
        assert_eq!(r.finish_reset(), Ok(()));
        assert!(r.header().is_none());

        // truncated: error reported, reader still reset
        r.write_all(&a[..a.len() - 2]).unwrap();
        while r.next_packet().unwrap().is_some() {}
        assert_eq!(r.finish_reset(), Err(Error::UnexpectedEof { leftover: 17 }));
        assert!(r.header().is_none());
        assert_eq!(r.space().len(), 128);

        // empty input
        assert_eq!(r.finish_reset(), Err(Error::TruncatedHeader { have: 0 }));
    }

    #[test]
    fn no_fcs() {
        let h = GlobalHeader::parse(&build(MAGIC_USEC, false, 105, &[])).unwrap();
        assert_eq!(h.link_type(), 105);
        assert_eq!(h.fcs_len(), None);
    }

    #[test]
    fn big_endian_nanos() {
        let pkts = sample();
        let file = build(MAGIC_NSEC, true, 1, &pkts);
        let (out, fin) = run(&file, 256, 13);
        check(&out, &pkts, TsPrecision::Nano);
        assert!(fin.is_ok());
        assert_eq!(out[2].0.timestamp_ns(), 3_000_000_030);
    }

    #[test]
    fn timestamp_micro() {
        let (out, _) = run(&build(MAGIC_USEC, true, 1, &sample()), 256, 99);
        assert_eq!(out[0].0.timestamp_ns(), 1_000_010_000);
    }

    #[test]
    fn bad_magic() {
        let mut r = PcapReader::new(64).unwrap();
        r.write_all(&[0u8; 24]).unwrap();
        assert_eq!(r.next_packet().unwrap_err(), Error::BadMagic(0));
    }

    #[test]
    fn pcapng_rejected() {
        let mut file = build(MAGIC_USEC, false, 1, &[]);
        file[..4].copy_from_slice(&[0x0a, 0x0d, 0x0d, 0x0a]);
        let mut r = PcapReader::new(64).unwrap();
        r.write_all(&file).unwrap();
        assert_eq!(r.next_packet().unwrap_err(), Error::UnsupportedPcapng);
    }

    #[test]
    fn buffer_too_small() {
        assert_eq!(
            PcapReader::new(MIN_CAPACITY - 1).unwrap_err(),
            Error::BufferTooSmall {
                capacity: MIN_CAPACITY - 1,
                minimum: MIN_CAPACITY
            }
        );
        assert!(PcapReader::new(MIN_CAPACITY).is_ok());
    }

    #[test]
    fn packet_too_large() {
        let file = build(MAGIC_USEC, false, 1, &[pkt(1, &[0; 100])]);
        let mut r = PcapReader::new(64).unwrap();
        let n = r.write(&file).unwrap();
        assert_eq!(n, 64);
        assert_eq!(
            r.next_packet().unwrap_err(),
            Error::PacketTooLarge {
                needed: 116,
                capacity: 64
            }
        );
    }

    #[test]
    fn min_capacity_packet_fits_exactly() {
        // header-only packets plus one that exactly fills the buffer
        let pkts = vec![pkt(1, b""), pkt(2, &[7; 24])];
        let file = build(MAGIC_USEC, false, 1, &pkts);
        let (out, fin) = run(&file, MIN_CAPACITY, usize::MAX);
        check(&out, &pkts, TsPrecision::Micro);
        assert!(fin.is_ok());
    }

    #[test]
    fn truncated_in_global_header() {
        let file = build(MAGIC_USEC, false, 1, &[]);
        let (_, fin) = run(&file[..10], 64, usize::MAX);
        assert_eq!(fin.unwrap_err(), Error::TruncatedHeader { have: 10 });
    }

    #[test]
    fn empty_file_is_truncated() {
        let (_, fin) = run(&[], 64, usize::MAX);
        assert_eq!(fin.unwrap_err(), Error::TruncatedHeader { have: 0 });
    }

    #[test]
    fn truncated_in_packet() {
        let pkts = sample();
        let file = build(MAGIC_USEC, false, 1, &pkts);
        // cut 3 bytes into the last packet's data
        let cut = file.len() - pkts[3].data.len() + 3;
        let (out, fin) = run(&file[..cut], 256, 5);
        check(&out, &pkts[..3], TsPrecision::Micro);
        assert_eq!(fin.unwrap_err(), Error::UnexpectedEof { leftover: 19 });
    }

    #[test]
    fn eof_expected_tracks_state() {
        let file = build(MAGIC_USEC, false, 1, &[pkt(1, b"abc")]);
        let mut r = PcapReader::new(64).unwrap();
        assert!(!r.eof_expected());
        r.write_all(&file[..30]).unwrap();
        assert!(r.next_packet().unwrap().is_none());
        assert!(!r.eof_expected());
        r.write_all(&file[30..]).unwrap();
        {
            let p = r.next_packet().unwrap().unwrap();
            assert_eq!(p.data(), b"abc");
        }
        assert!(r.next_packet().unwrap().is_none());
        assert!(r.eof_expected());
    }

    #[test]
    fn forget_rereads_packet() {
        let file = build(MAGIC_USEC, false, 1, &[pkt(1, b"abc"), pkt(2, b"de")]);
        let mut r = PcapReader::new(128).unwrap();
        r.write_all(&file).unwrap();
        std::mem::forget(r.next_packet().unwrap().unwrap());
        assert_eq!(r.next_packet().unwrap().unwrap().data(), b"abc");
        assert_eq!(r.next_packet().unwrap().unwrap().data(), b"de");
        assert!(r.next_packet().unwrap().is_none());
    }

    #[test]
    fn new_with_buffer_keeps_existing_data() {
        let pkts = sample();
        let file = build(MAGIC_USEC, false, 1, &pkts);
        // prefill a buffer with the start of the file, at a nonzero offset
        let mut buf = Buffer::with_capacity(256);
        buf.write_all(b"junk").unwrap();
        buf.write_all(&file[..50]).unwrap();
        buf.consume(4);
        let mut r = PcapReader::new_with_buffer(buf).unwrap();
        r.write_all(&file[50..]).unwrap();
        let mut out = Vec::new();
        while let Some(p) = r.next_packet().unwrap() {
            out.push((p.header, p.data().to_vec()));
        }
        check(&out, &pkts, TsPrecision::Micro);
        let buf = r.finish().unwrap();
        assert_eq!(buf.capacity(), 256);
    }

    #[test]
    fn into_buffer_returns_unread() {
        let file = build(MAGIC_USEC, false, 1, &[pkt(1, b"abc")]);
        let mut r = PcapReader::new(64).unwrap();
        r.write_all(&file[..30]).unwrap();
        assert!(r.next_packet().unwrap().is_none());
        assert_eq!(r.into_buffer().data(), &file[24..30]);
    }

    fn run_slice(file: &[u8]) -> (Vec<(PacketHeader, Vec<u8>)>, Result<()>) {
        let mut r = SliceReader::new(file);
        let mut out = Vec::new();
        while let Some((h, d)) = r.next_packet().unwrap() {
            out.push((h, d.to_vec()));
        }
        (out, r.finish())
    }

    #[test]
    fn slice_matches_streaming() {
        for (magic, big, prec) in [
            (MAGIC_USEC, false, TsPrecision::Micro),
            (MAGIC_NSEC, true, TsPrecision::Nano),
        ] {
            let pkts = sample();
            let file = build(magic, big, 1, &pkts);
            let (out, fin) = run_slice(&file);
            check(&out, &pkts, prec);
            assert!(fin.is_ok());
            assert_eq!(out, run(&file, 256, 7).0);
        }
    }

    #[test]
    fn slice_header() {
        let file = build(MAGIC_USEC, false, 101, &sample());
        let mut r = SliceReader::new(&file);
        assert!(r.header().is_none());
        assert_eq!(r.read_header().unwrap().unwrap().link_type(), 101);
        assert_eq!(r.header().unwrap().snaplen, 65535);
    }

    #[test]
    fn slice_header_only_is_ok() {
        let file = build(MAGIC_USEC, false, 1, &[]);
        let (out, fin) = run_slice(&file);
        assert!(out.is_empty());
        assert!(fin.is_ok());
    }

    #[test]
    fn slice_truncated() {
        let file = build(MAGIC_USEC, false, 1, &[]);
        assert_eq!(
            run_slice(&file[..10]).1.unwrap_err(),
            Error::TruncatedHeader { have: 10 }
        );
        assert_eq!(
            run_slice(&[]).1.unwrap_err(),
            Error::TruncatedHeader { have: 0 }
        );

        let pkts = sample();
        let file = build(MAGIC_USEC, false, 1, &pkts);
        let cut = file.len() - pkts[3].data.len() + 3;
        let (out, fin) = run_slice(&file[..cut]);
        check(&out, &pkts[..3], TsPrecision::Micro);
        assert_eq!(fin.unwrap_err(), Error::UnexpectedEof { leftover: 19 });
        // cut inside a packet header
        let (out, fin) = run_slice(&file[..file.len() - pkts[3].data.len() - 5]);
        assert_eq!(out.len(), 3);
        assert_eq!(fin.unwrap_err(), Error::UnexpectedEof { leftover: 11 });
    }

    #[test]
    fn slice_bad_magic() {
        let mut file = build(MAGIC_USEC, false, 1, &[]);
        file[..4].copy_from_slice(&0x0a0d_0d0au32.to_le_bytes());
        assert_eq!(
            SliceReader::new(&file).next_packet().unwrap_err(),
            Error::UnsupportedPcapng
        );
    }
}
