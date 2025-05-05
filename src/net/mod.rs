use std::{fmt, net::IpAddr, time::Duration};

use bincode::{Decode, Encode};
use packet::IcmpMessage;
use serde::{Deserialize, Serialize};

pub mod gen;
pub mod packet;
pub mod ping;

#[derive(Debug, Clone, Serialize, Deserialize, Encode, Decode)]
pub struct Response {
    pub ip: IpAddr,
    pub roundtrip: Duration,
    pub response_type: ResponseType,
}

#[derive(Debug, Clone, Serialize, Deserialize, Encode, Decode)]
pub enum ResponseType {
    EchoReply,
    DestinationUnreachable(u8),
    TimeExceeded(u8),
    ReservedIp,
}

impl fmt::Display for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} -> ", self.ip)?;

        match self.response_type {
            ResponseType::EchoReply => write!(f, "Echo Reply"),
            ResponseType::DestinationUnreachable(c) => write!(
                f,
                "[3,{}]: {}",
                c,
                match c {
                    0 => "Destination network unreachable",
                    1 => "Destination host unreachable",
                    2 => "Destination protocol unreachable",
                    3 => "Destination port unreachable",
                    4 => "Fragmentation required, and DF flag set",
                    5 => "Source route failed",
                    6 => "Destination network unknown",
                    7 => "Destination host unknown",
                    8 => "Source host isolated",
                    9 => "Network administratively prohibited",
                    10 => "Host administratively prohibited",
                    11 => "Network unreachable for ToS",
                    12 => "Host unreachable for ToS",
                    13 => "Communication administratively prohibited",
                    14 => "Host Precedence Violation",
                    15 => "Precedence cutoff in effect",
                    _ => "Destination Unreachable (unknown code)",
                }
            ),
            ResponseType::TimeExceeded(c) => write!(
                f,
                "[11,{}]: {}",
                c,
                match c {
                    0 => "Time to live (TTL) expired in transit",
                    1 => "Fragment reassembly time exceeded",
                    _ => "Time Exceeded (unknown code)",
                }
            ),
            ResponseType::ReservedIp => todo!(),
        }?;

        write!(f, " time={:.2} ms", self.roundtrip.as_secs_f32() * 1000.)
    }
}

impl From<IcmpMessage> for ResponseType {
    fn from(value: IcmpMessage) -> Self {
        match value {
            IcmpMessage::EchoReply(_) => ResponseType::EchoReply,
            IcmpMessage::DestinationUnreachable(c, _) => ResponseType::DestinationUnreachable(c),
            IcmpMessage::TimeExceeded(c, _) => ResponseType::TimeExceeded(c),
        }
    }
}
