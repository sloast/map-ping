use std::{net::IpAddr, time::Duration};

use packet::IcmpMessage;
use serde::{Deserialize, Serialize};

pub mod gen;
pub mod packet;
pub mod ping;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    pub ip: IpAddr,
    pub roundtrip: Duration,
    pub response_type: ResponseType,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ResponseType {
    EchoReply,
    EchoRequest,
    DestinationUnreachable(u8),
    RedirectMessage(u8),
    TimeExceeded(u8),
}

impl From<IcmpMessage> for ResponseType {
    fn from(value: IcmpMessage) -> Self {
        match value {
            IcmpMessage::EchoRequest(_) => ResponseType::EchoRequest,
            IcmpMessage::EchoReply(_) => ResponseType::EchoReply,
            IcmpMessage::DestinationUnreachable(c, _) => ResponseType::DestinationUnreachable(c),
            IcmpMessage::RedirectMessage(c) => ResponseType::RedirectMessage(c),
            IcmpMessage::TimeExceeded(c, _) => ResponseType::TimeExceeded(c),
        }
    }
}
