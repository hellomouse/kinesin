//! pcap `LINKTYPE_*` values, as returned by
//! [`GlobalHeader::link_type`](crate::GlobalHeader::link_type).
//!
//! See <https://www.tcpdump.org/linktypes.html>. Note that some `LINKTYPE_*`
//! values differ from the platform's `DLT_*` value of the same name (e.g.
//! `LINKTYPE_RAW` is 101 but `DLT_RAW` is 12 or 14).

/// BSD loopback: 4-byte host-byte-order address family, then the packet.
pub const NULL: u16 = 0;
/// Ethernet.
pub const ETHERNET: u16 = 1;
/// Raw IP; IPv4 or IPv6 determined by the IP version field.
pub const RAW: u16 = 101;
/// IEEE 802.11 wireless.
pub const IEEE802_11: u16 = 105;
/// OpenBSD loopback: 4-byte network-byte-order address family, then the
/// packet.
pub const LOOP: u16 = 108;
/// Linux "cooked" capture, version 1.
pub const LINUX_SLL: u16 = 113;
/// IEEE 802.11 with a radiotap header.
pub const IEEE802_11_RADIOTAP: u16 = 127;
/// Raw IPv4.
pub const IPV4: u16 = 228;
/// Raw IPv6.
pub const IPV6: u16 = 229;
/// Linux "cooked" capture, version 2.
pub const LINUX_SLL2: u16 = 276;
