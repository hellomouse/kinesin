use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::Flow;

/// extra information that may be associated with the packet
#[derive(Clone, Serialize, Deserialize)]
#[serde(untagged, from = "PacketExtraRepr")]
pub enum PacketExtra {
    None,
    LegacyPcap {
        /// packet number
        index: u64,
        /// timestamp (seconds)
        ts_sec: u32,
        /// timestamp (microseconds)
        ts_usec: u32,
    },
}

/// Deserialize-only form of [`PacketExtra`]. `PacketExtra` is `#[serde(flatten)]`ed into
/// [`SerializedSegment`], where `PacketExtra::None` serializes to no fields at all. Deserializing
/// that hands the untagged enum an empty map, which a unit variant rejects (it only accepts
/// `null`), so accept an empty map (or `null`) as `None` here.
#[derive(Deserialize)]
#[serde(untagged)]
enum PacketExtraRepr {
    LegacyPcap {
        index: u64,
        ts_sec: u32,
        ts_usec: u32,
    },
    Null,
    Empty {},
}

impl From<PacketExtraRepr> for PacketExtra {
    fn from(repr: PacketExtraRepr) -> Self {
        match repr {
            PacketExtraRepr::LegacyPcap {
                index,
                ts_sec,
                ts_usec,
            } => PacketExtra::LegacyPcap {
                index,
                ts_sec,
                ts_usec,
            },
            PacketExtraRepr::Null | PacketExtraRepr::Empty {} => PacketExtra::None,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct ConnInfo {
    pub id: Uuid,
    pub src_addr: IpAddr,
    pub src_port: u16,
    pub dst_addr: IpAddr,
    pub dst_port: u16,
}

impl ConnInfo {
    pub fn new(uuid: Uuid, flow: &Flow) -> Self {
        ConnInfo {
            id: uuid,
            src_addr: flow.src_addr,
            src_port: flow.src_port,
            dst_addr: flow.dst_addr,
            dst_port: flow.dst_port,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum SerializedSegment {
    #[serde(rename = "data")]
    Data {
        offset: u64,
        len: usize,
        is_retransmit: bool,
        reverse_acked: u64,
        #[serde(flatten)]
        extra: PacketExtra,
    },
    #[serde(rename = "ack")]
    Ack {
        offset: u64,
        window: usize,
        reverse_acked: u64,
        #[serde(flatten)]
        extra: PacketExtra,
    },
    #[serde(rename = "fin")]
    Fin {
        offset: u64,
        reverse_acked: u64,
        #[serde(flatten)]
        extra: PacketExtra,
    },
    #[serde(rename = "rst")]
    Rst {
        offset: u64,
        reverse_acked: u64,
        #[serde(flatten)]
        extra: PacketExtra,
    },
    #[serde(rename = "gap")]
    Gap { offset: u64, len: u64 },
}

impl SerializedSegment {
    pub fn new_gap(offset: u64, len: u64) -> Self {
        Self::Gap { offset, len }
    }
}

#[cfg(test)]
mod test {
    use std::net::Ipv4Addr;

    use serde_json::Value;
    use uuid::Uuid;

    use super::{ConnInfo, PacketExtra, SerializedSegment};
    use crate::{Flow, IPPROTO_TCP};

    fn roundtrip<T: serde::Serialize + serde::de::DeserializeOwned>(value: &T) {
        let first = serde_json::to_string(value).unwrap();
        let parsed: T = serde_json::from_str(&first)
            .unwrap_or_else(|e| panic!("failed to deserialize {first}: {e}"));
        let second = serde_json::to_string(&parsed).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&first).unwrap(),
            serde_json::from_str::<Value>(&second).unwrap(),
        );
    }

    #[test]
    fn roundtrip_conn_info() {
        let flow = Flow {
            proto: IPPROTO_TCP,
            src_addr: Ipv4Addr::new(10, 0, 0, 1).into(),
            src_port: 1234,
            dst_addr: Ipv4Addr::new(10, 0, 0, 2).into(),
            dst_port: 80,
        };
        roundtrip(&flow);
        roundtrip(&ConnInfo::new(Uuid::new_v4(), &flow));
    }

    #[test]
    fn roundtrip_segments() {
        let pcap = || PacketExtra::LegacyPcap {
            index: 5,
            ts_sec: 1700000000,
            ts_usec: 123,
        };
        for extra in [PacketExtra::None, pcap()] {
            roundtrip(&SerializedSegment::Data {
                offset: 0,
                len: 10,
                is_retransmit: false,
                reverse_acked: 1,
                extra: extra.clone(),
            });
            roundtrip(&SerializedSegment::Ack {
                offset: 10,
                window: 65535,
                reverse_acked: 1,
                extra: extra.clone(),
            });
            roundtrip(&SerializedSegment::Fin {
                offset: 10,
                reverse_acked: 1,
                extra: extra.clone(),
            });
            roundtrip(&SerializedSegment::Rst {
                offset: 10,
                reverse_acked: 1,
                extra,
            });
        }
        roundtrip(&SerializedSegment::new_gap(10, 20));
        // standalone (not flattened), None serializes as null
        roundtrip(&PacketExtra::None);
        roundtrip(&pcap());
    }
}
