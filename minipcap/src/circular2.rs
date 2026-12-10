use std::io::{BufRead, Read, Write};

#[derive(Debug, Clone)]
pub struct Buffer {
    /// backing buffer
    buf: Vec<u8>,
    /// pointer to start of data
    start: usize,
    /// pointer to end of data
    end: usize,
}

impl Buffer {
    /// create buffer with given capacity
    pub fn with_capacity(capacity: usize) -> Buffer {
        let buf = vec![0; capacity];
        Buffer {
            buf,
            start: 0,
            end: 0,
        }
    }

    /// create buffer by copying slice
    pub fn from_slice(data: &[u8]) -> Buffer {
        Buffer {
            buf: data.to_owned(),
            start: 0,
            end: data.len(),
        }
    }

    /// Create buffer from backing [`Vec`].
    ///
    /// This will create an empty buffer that reuses the allocation of the
    /// provided `Vec` up to `vec.len()`. The backing `Vec` should typically
    /// have `vec.len() == vec.capacity()`.
    pub fn from_backing_vec(vec: Vec<u8>) -> Buffer {
        Buffer {
            buf: vec,
            start: 0,
            end: 0,
        }
    }

    /// Recover the backing [`Vec`] from this buffer.
    pub fn into_inner(self) -> Vec<u8> {
        self.buf
    }

    /// resize buffer to a larger size
    pub fn grow(&mut self, new_size: usize) -> bool {
        if new_size <= self.buf.len() {
            false
        } else {
            self.buf.resize(new_size, 0);
            true
        }
    }

    /// return data currently available to consume
    pub fn available_data(&self) -> usize {
        self.end - self.start
    }

    /// return available space for new data
    pub fn available_space(&self) -> usize {
        self.buf.len() - self.end
    }

    /// return capacity of backing buffer
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// return if buffer is empty (no data to read)
    pub fn empty(&self) -> bool {
        self.end == self.start
    }

    /// Mark data as having been consumed.
    ///
    /// # Panics
    ///
    /// Panics when `count` is greater than the buffer's available data.
    pub fn consume(&mut self, count: usize) {
        if count > self.available_data() {
            panic!("attempted to consume more data than available");
        }
        self.start += count;

        if self.empty() {
            self.reset();
        }
    }

    /// Inform buffer that new data has been written to available space.
    ///
    /// # Panics
    ///
    /// Panics when `count` is greater than the buffer's available space.
    pub fn fill(&mut self, count: usize) {
        if count > self.available_space() {
            panic!("attempted to write more data than available space");
        }
        self.end += count;
    }

    /// return pointer to start of data
    pub fn position(&self) -> usize {
        self.start
    }

    /// reset start/end pointers to beginning of backing buffer, will not modify data
    pub fn reset(&mut self) {
        self.start = 0;
        self.end = 0;
    }

    /// returns slice with data available to read
    pub fn data(&self) -> &[u8] {
        &self.buf[self.start..self.end]
    }

    /// returns slice with space available to write
    pub fn space(&mut self) -> &mut [u8] {
        &mut self.buf[self.end..]
    }

    /// move remaining data to beginning of buffer and reset position() to 0
    pub fn shift(&mut self) {
        if self.start == 0 {
            return;
        }

        let len = self.end - self.start;
        self.buf.copy_within(self.start..self.end, 0);
        self.start = 0;
        self.end = len;
    }

    /// Shift data as needed to fit `n` additional bytes.
    ///
    /// Returns `Ok(available_space)` if the buffer can fit `n` additional bytes,
    /// or `Err(needed_capacity)` if the buffer needs to be resized to
    /// `needed_caapcity` in order to fit.
    pub fn shift_if_needed(&mut self, n: usize) -> Result<usize, usize> {
        if self.available_space() >= n {
            return Ok(self.available_space());
        }
        self.shift();
        if self.available_space() >= n {
            Ok(self.available_space())
        } else {
            Err(self.available_data() + n)
        }
    }
}

impl Read for Buffer {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read_from = self.data();
        let read_len = read_from.len().min(buf.len());
        buf[..read_len].copy_from_slice(&read_from[..read_len]);
        self.consume(read_len);
        Ok(read_len)
    }
}

impl BufRead for Buffer {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        Ok(self.data())
    }

    /// Mark data as having been consumed.
    ///
    /// # Panics
    ///
    /// Panics when `count` is greater than the buffer's available data.
    fn consume(&mut self, amount: usize) {
        self.consume(amount);
    }
}

impl Write for Buffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let write_to = self.space();
        let write_len = write_to.len().min(buf.len());
        write_to[..write_len].copy_from_slice(&buf[..write_len]);
        self.end += write_len;
        Ok(write_len)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn test_write(target: &mut Buffer, buf: &[u8]) {
        assert_eq!(target.write(buf).unwrap(), buf.len());
    }

    #[test]
    fn fill_and_consume() {
        let mut b = Buffer::with_capacity(10);
        assert_eq!(b.available_data(), 0);
        assert_eq!(b.available_space(), 10);
        let res = b.write(b"abcd");
        assert!(matches!(res, Ok(4)));
        assert_eq!(b.available_data(), 4);
        assert_eq!(b.available_space(), 6);

        assert_eq!(b.data(), &b"abcd"[..]);

        b.consume(2);
        assert_eq!(b.available_data(), 2);
        assert_eq!(b.available_space(), 6);
        assert_eq!(b.data(), &b"cd"[..]);

        b.shift();
        assert_eq!(b.available_data(), 2);
        assert_eq!(b.available_space(), 8);
        assert_eq!(b.data(), &b"cd"[..]);

        assert_eq!(b.write(&b"efghijklmnop"[..]).ok(), Some(8));
        assert_eq!(b.available_data(), 10);
        assert_eq!(b.available_space(), 0);
        assert_eq!(b.data(), &b"cdefghijkl"[..]);
        b.shift();
        assert_eq!(b.available_data(), 10);
        assert_eq!(b.available_space(), 0);
        assert_eq!(b.data(), &b"cdefghijkl"[..]);
    }

    #[test]
    fn set_position() {
        let mut output = [0; 5];
        let mut b = Buffer::with_capacity(10);
        test_write(&mut b, b"abcdefgh");
        let _ = b.read(&mut output).unwrap();
        assert_eq!(b.available_data(), 3);
        assert_eq!(b.position(), 5);
    }

    #[test]
    fn empty_write_is_ok_zero() {
        let mut b = Buffer::with_capacity(4);
        assert_eq!(b.write(&[]).unwrap(), 0);
        assert!(b.empty());
    }

    #[test]
    fn write_to_full_buffer() {
        let mut b = Buffer::with_capacity(4);
        assert_eq!(b.write(b"abcdef").unwrap(), 4);
        assert_eq!(b.write(b"x").unwrap(), 0);
        assert_eq!(b.data(), b"abcd");
        // write_all must report WriteZero rather than spin
        let err = b.write_all(b"x").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WriteZero);
    }

    #[test]
    fn consume_all_resets() {
        let mut b = Buffer::with_capacity(8);
        test_write(&mut b, b"abcd");
        b.consume(4);
        assert!(b.empty());
        assert_eq!(b.position(), 0);
        assert_eq!(b.available_space(), 8);
    }

    #[test]
    fn consume_zero_on_empty_is_noop() {
        let mut b = Buffer::with_capacity(8);
        b.consume(0);
        assert_eq!(b.position(), 0);
    }

    #[test]
    fn read_all_resets() {
        let mut b = Buffer::with_capacity(8);
        test_write(&mut b, b"abcd");
        let mut out = [0; 8];
        assert_eq!(b.read(&mut out).unwrap(), 4);
        assert_eq!(&out[..4], b"abcd");
        assert_eq!(b.position(), 0);
        assert_eq!(b.available_space(), 8);
        // reading an empty buffer yields EOF
        assert_eq!(b.read(&mut out).unwrap(), 0);
    }

    #[test]
    fn read_into_empty_slice() {
        let mut b = Buffer::from_slice(b"abc");
        assert_eq!(b.read(&mut []).unwrap(), 0);
        assert_eq!(b.data(), b"abc");
    }

    #[test]
    #[should_panic(expected = "consume more data")]
    fn consume_too_much_panics() {
        let mut b = Buffer::with_capacity(8);
        test_write(&mut b, b"ab");
        b.consume(3);
    }

    #[test]
    #[should_panic(expected = "more data than available space")]
    fn fill_too_much_panics() {
        let mut b = Buffer::with_capacity(4);
        b.fill(5);
    }

    #[test]
    fn space_and_fill() {
        let mut b = Buffer::with_capacity(8);
        b.space()[..3].copy_from_slice(b"xyz");
        assert!(b.empty(), "data is not visible until fill()");
        b.fill(3);
        assert_eq!(b.data(), b"xyz");
        assert_eq!(b.space().len(), 5);
    }

    #[test]
    fn shift_noop_at_start() {
        let mut b = Buffer::with_capacity(8);
        test_write(&mut b, b"abc");
        b.shift();
        assert_eq!(b.data(), b"abc");
        assert_eq!(b.position(), 0);
    }

    #[test]
    fn shift_overlapping() {
        // remaining data overlaps its destination
        let mut b = Buffer::with_capacity(8);
        test_write(&mut b, b"abcdefgh");
        b.consume(2);
        b.shift();
        assert_eq!(b.data(), b"cdefgh");
        assert_eq!(b.available_space(), 2);
    }

    #[test]
    fn grow_preserves_data() {
        let mut b = Buffer::with_capacity(4);
        test_write(&mut b, b"abcd");
        b.consume(1);
        assert!(!b.grow(4));
        assert!(!b.grow(2));
        assert!(b.grow(8));
        assert_eq!(b.capacity(), 8);
        assert_eq!(b.data(), b"bcd");
        assert_eq!(b.available_space(), 4);
    }

    #[test]
    fn from_slice_starts_full() {
        let b = Buffer::from_slice(b"hello");
        assert_eq!(b.capacity(), 5);
        assert_eq!(b.available_data(), 5);
        assert_eq!(b.available_space(), 0);
        assert_eq!(b.data(), b"hello");
    }

    #[test]
    fn from_backing_vec_starts_empty() {
        let b = Buffer::from_backing_vec(vec![1, 2, 3, 4]);
        assert!(b.empty());
        assert_eq!(b.capacity(), 4);
        assert_eq!(b.available_space(), 4);

        // only len counts, not spare capacity
        let b = Buffer::from_backing_vec(Vec::with_capacity(64));
        assert_eq!(b.capacity(), 0);
    }

    #[test]
    fn into_inner_roundtrip() {
        let mut b = Buffer::with_capacity(4);
        test_write(&mut b, b"ab");
        let v = b.into_inner();
        assert_eq!(v.len(), 4);
        assert_eq!(&v[..2], b"ab");
    }

    #[test]
    fn reset_discards_data() {
        let mut b = Buffer::with_capacity(4);
        test_write(&mut b, b"abc");
        b.consume(1);
        b.reset();
        assert!(b.empty());
        assert_eq!(b.position(), 0);
        assert_eq!(b.available_space(), 4);
    }

    #[test]
    fn bufread_consume_uses_inherent() {
        let mut b = Buffer::from_slice(b"abcd");
        assert_eq!(BufRead::fill_buf(&mut b).unwrap(), b"abcd");
        BufRead::consume(&mut b, 1);
        assert_eq!(b.data(), b"bcd");
        BufRead::consume(&mut b, 3);
        assert!(b.empty());
        assert_eq!(b.position(), 0);
    }

    #[test]
    fn bufread_lines() {
        let b = Buffer::from_slice(b"one\ntwo\nthree");
        let lines: Vec<String> = b.lines().map(Result::unwrap).collect();
        assert_eq!(lines, ["one", "two", "three"]);
    }

    #[test]
    fn streaming_parse_loop() {
        // simulate a reader feeding a parser that needs whole 4-byte frames
        let mut src: &[u8] = b"AAAABBBBCCCCDD";
        let mut b = Buffer::with_capacity(6);
        let mut frames = Vec::new();
        loop {
            b.shift();
            let n = src.read(b.space()).unwrap();
            b.fill(n);
            while b.available_data() >= 4 {
                frames.push(b.data()[..4].to_vec());
                b.consume(4);
            }
            if n == 0 {
                break;
            }
        }
        assert_eq!(frames, [b"AAAA", b"BBBB", b"CCCC"]);
        assert_eq!(b.data(), b"DD");
    }

    #[test]
    fn shift_if_needed_enough_space_no_shift() {
        let mut b = Buffer::with_capacity(8);
        test_write(&mut b, b"abcd");
        b.consume(2);
        assert_eq!(b.shift_if_needed(4), Ok(4));
        // must not have moved data when space was already sufficient
        assert_eq!(b.position(), 2);
        assert_eq!(b.data(), b"cd");
    }

    #[test]
    fn shift_if_needed_zero() {
        let mut b = Buffer::from_slice(b"full");
        assert_eq!(b.shift_if_needed(0), Ok(0));
        assert_eq!(b.data(), b"full");
    }

    #[test]
    fn shift_if_needed_shifts_to_fit() {
        let mut b = Buffer::with_capacity(8);
        test_write(&mut b, b"abcdefgh");
        b.consume(5);
        assert_eq!(b.available_space(), 0);
        assert_eq!(b.shift_if_needed(3), Ok(5));
        assert_eq!(b.position(), 0);
        assert_eq!(b.data(), b"fgh");
        assert_eq!(b.available_space(), 5);
    }

    #[test]
    fn shift_if_needed_exact_fit() {
        let mut b = Buffer::with_capacity(8);
        test_write(&mut b, b"abcdefgh");
        b.consume(3);
        assert_eq!(b.shift_if_needed(3), Ok(3));
        assert_eq!(b.data(), b"defgh");
    }

    #[test]
    fn shift_if_needed_too_small() {
        let mut b = Buffer::with_capacity(8);
        test_write(&mut b, b"abcdefgh");
        b.consume(2);
        // 6 bytes of data + 4 more needs capacity 10
        assert_eq!(b.shift_if_needed(4), Err(10));
        // data is still shifted on failure
        assert_eq!(b.position(), 0);
        assert_eq!(b.data(), b"cdefgh");
    }

    #[test]
    fn shift_if_needed_err_then_grow() {
        let mut b = Buffer::with_capacity(4);
        test_write(&mut b, b"abcd");
        b.consume(1);
        let needed = b.shift_if_needed(5).unwrap_err();
        assert_eq!(needed, 8);
        assert!(b.grow(needed));
        assert_eq!(b.shift_if_needed(5), Ok(5));
        test_write(&mut b, b"efghi");
        assert_eq!(b.data(), b"bcdefghi");
        assert_eq!(b.available_space(), 0);
    }

    #[test]
    fn shift_if_needed_empty_after_consume() {
        // consume-to-empty already resets, so no shift is needed
        let mut b = Buffer::with_capacity(4);
        test_write(&mut b, b"abcd");
        b.consume(4);
        assert_eq!(b.shift_if_needed(4), Ok(4));
    }

    #[test]
    fn streaming_parse_loop_shift_if_needed() {
        // frames are 1-byte length prefix + payload; buffer starts too small
        let mut src: &[u8] = b"\x02ab\x06abcdef\x01z";
        let mut b = Buffer::with_capacity(3);
        let mut frames: Vec<Vec<u8>> = Vec::new();
        let mut want = 1;
        loop {
            if let Err(cap) = b.shift_if_needed(want - b.available_data().min(want)) {
                b.grow(cap);
            }
            let n = src.read(b.space()).unwrap();
            b.fill(n);
            loop {
                let Some(&len) = b.data().first() else {
                    want = 1;
                    break;
                };
                let frame_len = 1 + len as usize;
                if b.available_data() < frame_len {
                    want = frame_len;
                    break;
                }
                frames.push(b.data()[1..frame_len].to_vec());
                b.consume(frame_len);
            }
            if n == 0 {
                break;
            }
        }
        assert_eq!(frames, [&b"ab"[..], b"abcdef", b"z"]);
        assert!(b.empty());
        assert_eq!(b.capacity(), 7);
    }
}
