use std::collections::HashMap;

use kinesin_rdt::common::ring_buffer::RingBuf;
use tracing::debug;
use tracing::warn;

use crate::connection::Connection;
use crate::connection::ConnectionState;
use crate::serialized::PacketExtra;
use crate::ConnectionHandler;
use crate::TcpMeta;

pub use parse_tcp_types::{Flow, FlowCompare, IPPROTO_TCP, IPPROTO_UDP};

/// [`Flow`] methods that need parse-tcp types
pub trait FlowExt {
    /// compare to TcpMeta
    fn compare_tcp_meta(&self, other: &TcpMeta) -> FlowCompare;
}

impl FlowExt for Flow {
    fn compare_tcp_meta(&self, other: &TcpMeta) -> FlowCompare {
        self.compare(&other.into())
    }
}

impl From<&TcpMeta> for Flow {
    fn from(value: &TcpMeta) -> Self {
        Flow {
            proto: IPPROTO_TCP,
            src_addr: value.src_addr,
            src_port: value.src_port,
            dst_addr: value.dst_addr,
            dst_port: value.dst_port,
        }
    }
}

/// a table of TCP connections
pub struct FlowTable<H: ConnectionHandler>
where
    H::InitialData: Clone,
{
    /// map holding flows by tuple
    pub map: HashMap<Flow, Connection<H>>,
    /// retired connections (usually closed)
    // hahahahaha watch this explode
    pub retired: RingBuf<Connection<H>>,
    /// whether retired connections should be saved
    pub save_retired: bool,
    /// initial data for ConnectionHandler
    pub handler_init_data: H::InitialData,
}

/// result of FlowTable::handle_packet_direct
pub enum HandlePacketResult {
    /// packet successfully processed
    Ok,
    /// packet ignored, possibly because it was a duplicate
    Dropped,
    /// flow not found in hash table, data returned
    NotFound,
    /// connection fatally desynchronized, data returned
    Desync,
}

impl<H: ConnectionHandler> FlowTable<H>
where
    H::InitialData: Clone,
{
    /// create new instance
    pub fn new(handler_init_data: H::InitialData) -> Self {
        Self {
            map: HashMap::new(),
            retired: RingBuf::new(),
            save_retired: false,
            handler_init_data,
        }
    }

    /// handle a packet, creating a flow if necessary
    pub fn handle_packet(
        &mut self,
        meta: &TcpMeta,
        data: &[u8],
        extra: &PacketExtra,
    ) -> Result<bool, H::ConstructError> {
        match self.handle_packet_direct(meta, data, extra) {
            HandlePacketResult::Ok => Ok(true),
            HandlePacketResult::Dropped => Ok(false),
            HandlePacketResult::NotFound => {
                // create the flow, then process again
                self.create_flow(meta.into(), self.handler_init_data.clone())?;
                match self.handle_packet_direct(meta, data, extra) {
                    HandlePacketResult::Ok => Ok(true),
                    HandlePacketResult::Dropped => Ok(false),
                    _ => unreachable!("result not possible"),
                }
            }
            HandlePacketResult::Desync => {
                // remove flow, then recreate and try again
                debug!("handle_packet: got desync, recreating flow");
                let flow: Flow = meta.into();
                self.retire_flow(flow.clone());
                self.create_flow(flow, self.handler_init_data.clone())?;
                match self.handle_packet_direct(meta, data, extra) {
                    HandlePacketResult::Ok => Ok(true),
                    HandlePacketResult::Dropped => Ok(false),
                    _ => unreachable!("result not possible"),
                }
            }
        }
    }

    /// handle a packet, return Err if flow does not exist (and return args)
    pub fn handle_packet_direct(
        &mut self,
        meta: &TcpMeta,
        data: &[u8],
        extra: &PacketExtra,
    ) -> HandlePacketResult {
        let flow = meta.into();
        let did_something;
        match self.map.get_mut(&flow) {
            Some(conn) => {
                did_something = conn.handle_packet(meta, data, extra);
                match conn.conn_state {
                    // remove flow if connection is no more
                    ConnectionState::Closed => self.retire_flow(flow),
                    ConnectionState::Desync => {
                        return HandlePacketResult::Desync;
                    }
                    _ => {}
                }
                if did_something {
                    HandlePacketResult::Ok
                } else {
                    HandlePacketResult::Dropped
                }
            }
            None => HandlePacketResult::NotFound,
        }
    }

    /// create flow
    pub fn create_flow(
        &mut self,
        flow: Flow,
        init_data: H::InitialData,
    ) -> Result<Option<Connection<H>>, H::ConstructError> {
        let conn = Connection::new(flow.clone(), init_data)?;
        debug!("new flow: {} {flow}", conn.uuid);
        Ok(self.map.insert(flow, conn))
    }

    pub fn retire_flow(&mut self, flow: Flow) {
        let Some(mut conn) = self.map.remove(&flow) else {
            warn!("retire_flow called on non-existent flow?: {flow}");
            return;
        };

        debug!("remove flow: {} {flow}", conn.uuid);
        conn.will_retire();
        if self.save_retired {
            self.retired.push_back(conn);
        }
    }

    /// close flowtable and retire all flows
    pub fn close(&mut self) {
        debug!("flowtable closing");
        for (flow, mut conn) in self.map.drain() {
            debug!("remove flow: {} {flow}", conn.uuid);
            conn.will_retire();
            if self.save_retired {
                self.retired.push_back(conn);
            }
        }
    }
}
