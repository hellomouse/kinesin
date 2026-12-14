//! Types produced by the parse-tcp reassembler and written by `tcpreassemble`.
//!
//! Split out from `parse-tcp` so that consumers of the output do not need to
//! pull in the reassembler and its dependencies. `parse-tcp` re-exports everything
//! here from its original module paths.

mod flow;
mod serialized;

pub use flow::{Direction, Flow, FlowCompare, IPPROTO_TCP, IPPROTO_UDP};
pub use serialized::{ConnInfo, PacketExtra, SerializedSegment};
