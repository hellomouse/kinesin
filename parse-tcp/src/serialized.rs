pub use parse_tcp_types::{ConnInfo, PacketExtra, SerializedSegment};

use crate::stream::{SegmentInfo, SegmentType};

impl From<&SegmentInfo> for SerializedSegment {
    fn from(info: &SegmentInfo) -> Self {
        match info.data {
            SegmentType::Data { len, is_retransmit } => Self::Data {
                offset: info.offset,
                len,
                is_retransmit,
                reverse_acked: info.reverse_acked,
                extra: info.extra.clone(),
            },
            SegmentType::Ack { window } => Self::Ack {
                offset: info.offset,
                window,
                reverse_acked: info.reverse_acked,
                extra: info.extra.clone(),
            },
            SegmentType::Fin { end_offset } => Self::Fin {
                offset: end_offset,
                reverse_acked: info.reverse_acked,
                extra: info.extra.clone(),
            },
            SegmentType::Rst => Self::Rst {
                offset: info.offset,
                reverse_acked: info.reverse_acked,
                extra: info.extra.clone(),
            },
        }
    }
}
