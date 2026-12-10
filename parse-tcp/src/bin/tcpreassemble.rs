use std::fs::File;
use std::io::{self, Read};
use std::path::PathBuf;

use clap::Parser as ClapParser;
use eyre::Context;
use minipcap::{linktype, PcapReader, TsPrecision};
use parse_tcp::flow_table::FlowTable;
use parse_tcp::handler::{DirectoryOutputHandler, DirectoryOutputSharedInfo, DumpHandler};
use parse_tcp::parser::{ParseLayer, TcpParser};
use parse_tcp::serialized::PacketExtra;
use parse_tcp::{initialize_logging, TcpMeta};
use tracing::{debug, error, info, warn};

const PCAP_READER_BUFFER_SIZE: usize = 4 << 20; // 4 MB

/// Reassemble TCP streams in a packet capture
#[derive(ClapParser, Debug)]
#[command(about, version)]
struct Args {
    /// Input capture file, supports pcap only (not yet pcapng)
    #[arg(index = 1)]
    input: PathBuf,
    /// Directory to write stream data. If not provided, will dump to stdout.
    #[arg(short = 'd', long)]
    output_dir: Option<PathBuf>,
}

fn main() -> eyre::Result<()> {
    initialize_logging();
    info!("Hello, world!");
    let args = Args::parse();
    let input = if args.input == *"-" {
        FileOrStdinReader::Stdin
    } else {
        FileOrStdinReader::File(File::open(args.input).wrap_err("cannot open file")?)
    };
    if let Some(out_dir) = args.output_dir {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        unsafe {
            info!("attempting to raise file limit");
            match i_want_more_files(1 << 20) {
                Ok(n) => info!("raised file limit to {n} files"),
                Err(e) => warn!("failed to raise file limit: {e:?}"),
            }
        }
        write_to_dir(input, out_dir)?;
    } else {
        dump_to_stdout(input)?;
    }
    Ok(())
}

enum FileOrStdinReader {
    File(File),
    Stdin,
}

macro_rules! impl_read_method {
    (fn $name:ident(&mut self $(, $arg_name:ident: $arg_ty:ty)?) -> $ret:ty) => {
        fn $name(&mut self $(, $arg_name: $arg_ty)?) -> $ret {
            match self {
                Self::File(f) => ::std::fs::File::$name(f $(, $arg_name)?),
                Self::Stdin => ::std::io::Stdin::$name(&mut ::std::io::stdin() $(, $arg_name)?)
            }
        }
    };
}

impl Read for FileOrStdinReader {
    impl_read_method!(fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize>);
    impl_read_method!(fn read_vectored(&mut self, bufs: &mut [std::io::IoSliceMut<'_>]) -> std::io::Result<usize>);
    impl_read_method!(fn read_to_end(&mut self, buf: &mut Vec<u8>) -> std::io::Result<usize>);
    impl_read_method!(fn read_to_string(&mut self, buf: &mut String) -> std::io::Result<usize>);
}

fn dump_to_stdout(input: FileOrStdinReader) -> eyre::Result<()> {
    let mut flowtable: FlowTable<DumpHandler> = FlowTable::new(());

    parse_packets(input, |meta, data, extra| {
        let _ = flowtable.handle_packet(&meta, data, &extra);
        Ok(())
    })?;

    flowtable.close();
    Ok(())
}

fn write_to_dir(input: FileOrStdinReader, out_dir: PathBuf) -> eyre::Result<()> {
    let (shared_info, errors_rx) =
        DirectoryOutputSharedInfo::new(out_dir).wrap_err("writing connections information file")?;
    let mut flowtable: FlowTable<DirectoryOutputHandler> = FlowTable::new(shared_info.clone());

    parse_packets(input, |meta, data: &[u8], extra| {
        flowtable.handle_packet(&meta, data, &extra)?;
        if let Ok(e) = errors_rx.try_recv() {
            return Err(e);
        }
        Ok(())
    })?;

    flowtable.close();
    drop(flowtable);
    shared_info.close()?;
    Ok(())
}

fn parse_packets(
    mut reader: impl Read,
    mut handler: impl FnMut(TcpMeta, &[u8], PacketExtra) -> eyre::Result<()>,
) -> eyre::Result<()> {
    let mut pcap =
        PcapReader::new(PCAP_READER_BUFFER_SIZE).wrap_err("failed to create PcapReader")?;
    let mut parser = TcpParser::new();
    let mut packet_counter = 0u64;
    loop {
        let n = match reader.read(pcap.space()) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).wrap_err("read error occured while reading pcap"),
        };
        pcap.commit(n);

        if pcap.header().is_none() {
            let Some(hdr) = pcap.read_header().wrap_err("failed to read pcap header")? else {
                continue;
            };
            debug!("pcap linktype: {}", hdr.linktype);
            parser.layer = match hdr.link_type() {
                linktype::ETHERNET => ParseLayer::Link,
                linktype::RAW | linktype::IPV4 | linktype::IPV6 => ParseLayer::IP,
                linktype::NULL => ParseLayer::BsdLoopback,
                _ => eyre::bail!("pcap header: unknown link type {}", hdr.linktype),
            };
        }

        while let Some(pkt) = pcap.next_packet().wrap_err("failed to parse pcap")? {
            let index = packet_counter;
            packet_counter += 1;
            let ts_usec = match pkt.header.ts_precision {
                TsPrecision::Micro => pkt.header.ts_frac,
                TsPrecision::Nano => pkt.header.ts_frac / 1000,
            };
            let extra = PacketExtra::LegacyPcap {
                index,
                ts_sec: pkt.header.ts_sec,
                ts_usec,
            };
            if let Some((meta, data)) = parser.parse_packet(pkt.data()) {
                handler(meta, data, extra)?;
            }
        }
    }

    match pcap.finish() {
        Ok(_) => debug!("eof"),
        Err(e) => error!("unexpected eof while reading pcap: {e}"),
    }
    Ok(())
}

/// raise RLIMIT_NOFILE so we can open more files
#[cfg(any(target_os = "linux", target_os = "macos"))]
unsafe fn i_want_more_files(more_files: u64) -> eyre::Result<u64> {
    macro_rules! raise_os_error {
        ($what:expr) => {
            let err = ::std::io::Error::last_os_error();
            return Err(::eyre::eyre!(err).wrap_err($what));
        };
    }
    let mut current_limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let ret = libc::getrlimit(libc::RLIMIT_NOFILE, &mut current_limit);
    if ret < 0 {
        raise_os_error!("getrlimit(RLIMIT_NOFILE)");
    }
    let new_limit = libc::rlimit {
        rlim_cur: current_limit.rlim_max.min(more_files),
        rlim_max: current_limit.rlim_max,
    };
    let ret = libc::setrlimit(libc::RLIMIT_NOFILE, &new_limit);
    if ret < 0 {
        raise_os_error!("setrlimit(RLIMIT_NOFILE");
    }
    Ok(new_limit.rlim_cur)
}
