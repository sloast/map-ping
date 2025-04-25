use std::{
    fmt::{self, Debug},
    io,
    mem::MaybeUninit,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    time::Instant,
};

use crate::net::packet::{IcmpV4, IcmpV6};

use super::packet::{
    Datagram, DatagramDecodeError, IcmpEchoRequest, IcmpMessage, RecvPacket, SendPacket,
};
use bincode::{Decode, Encode};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use thiserror::Error;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Encode, Decode)]
pub enum IpVer {
    V4,
    V6,
}

pub struct Pinger {
    pub ip_ver: IpVer,
    pub socket: Socket,
}

#[derive(Debug, Clone)]
pub struct PingResponseMessage {
    pub addr: IpAddr,
    pub msg: IcmpMessage,
    pub timestamp: Instant,
}

impl fmt::Display for PingResponseMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} -> ", self.addr)?;
        self.msg.fmt(f)
    }
}

// write!(
//     f,
//     "{} -> id={:#X} seq={}",
//     self.addr, self.data.ident, self.data.seq
// )?;
// if !self.data.payload.is_empty() {
//     write!(f, " payload={:X?}", self.data.payload)?;
// }
// Ok(())

impl Pinger {
    pub fn new(ip_version: IpVer) -> io::Result<Self> {
        let socket = match ip_version {
            IpVer::V4 => Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4)),
            IpVer::V6 => Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6)),
        }?;

        // socket.set_nonblocking(true)?;
        // socket.set_nodelay(true)?;
        // socket.set_read_timeout(Some(Duration::from_secs(1)))?;

        let p = Pinger {
            socket,
            ip_ver: ip_version,
        };

        Ok(p)
    }
    pub fn new_v4() -> io::Result<Self> {
        Self::new(IpVer::V4)
    }
    pub fn new_v6() -> io::Result<Self> {
        Self::new(IpVer::V6)
    }

    pub fn send_packet<T: SendPacket>(&self, packet: T, addr: IpAddr) -> io::Result<()> {
        let s_addr = SocketAddr::new(addr, 0);

        let local_addr = self.socket.local_addr()?.as_socket().unwrap().ip();

        let buf = match addr {
            IpAddr::V4(_) => packet.encode::<IcmpV4>(local_addr, addr),
            IpAddr::V6(_) => packet.encode::<IcmpV6>(local_addr, addr),
        };

        self.socket.send_to(&buf, &s_addr.into())?;

        Ok(())
    }

    pub fn recv(&self) -> Result<PingResponseMessage, RecvError> {
        let mut buf = [0u8; 80];
        let res = self.socket.recv_from(unsafe {
            &mut *(&mut buf as *const [u8] as *const [MaybeUninit<u8>] as *mut [MaybeUninit<u8>])
        })?;

        let timestamp = Instant::now();

        let (msg, addr) = if let IpVer::V4 = self.ip_ver {
            let packet = Datagram::decode::<IcmpV4>(&buf[..res.0])?;

            let addr = match packet.message {
                IcmpMessage::DestinationUnreachable(_, ip) | IcmpMessage::TimeExceeded(_, ip) => ip,
                _ => packet.header.source,
            };

            (packet.message, addr)
        } else {
            let message =
                IcmpMessage::decode::<IcmpV6>(&buf[..res.0]).map_err(DatagramDecodeError::Icmp)?;

            let addr = match message {
                IcmpMessage::DestinationUnreachable(_, ip) | IcmpMessage::TimeExceeded(_, ip) => ip,
                _ => res
                    .1
                    .as_socket()
                    .map(|v| SocketAddr::ip(&v))
                    .unwrap_or_else(|| {
                        eprintln!("Invalid socketAddr {:?}", res.1);
                        Ipv6Addr::UNSPECIFIED.into()
                    }),
            };

            (message, addr)
        };

        Ok(PingResponseMessage {
            addr,
            msg,
            timestamp,
        })
    }

    fn debug_print(buf: &[u8], addr: IpAddr) {
        println!("\n{:?}:\n{}", addr, {
            let mut result = String::new();
            for (i, b) in buf.iter().enumerate() {
                if i > 0 && i % 4 == 0 {
                    result.push('\n');
                }
                result.push_str(&format!("{:02X} ", b));
            }
            result
        });
    }

    pub fn ping(&self, addr: IpAddr) -> io::Result<()> {
        self.send_packet(
            &IcmpEchoRequest {
                ident: 0xAD,
                seq: 0,
                payload: Vec::new(),
            },
            addr,
        )?;

        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum RecvError {
    #[error("IO: {0}")]
    Io(#[from] io::Error),
    #[error("Decode: {0}")]
    Decode(#[from] DatagramDecodeError),
}
