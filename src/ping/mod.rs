use std::{
    io,
    net::{
        IpAddr::{self, V4, V6},
        Ipv4Addr, SocketAddr,
    },
    pin::Pin,
};

pub mod packet;

use packet::SendPacket;
use socket2::{Domain, Protocol, Socket, Type};

pub enum IPV {
    V4,
    V6,
}

pub struct Pinger {
    socket: Socket,
}

impl Pinger {
    pub fn new() -> io::Result<Self> {
        let socket = match IPV::V4 {
            IPV::V4 => Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4)),
            IPV::V6 => Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6)),
        }?;

        socket.set_nonblocking(true)?;

        let p = Pinger { socket };

        Ok(p)
    }

    pub fn send_echo_request(&self, addr: IpAddr) -> io::Result<()> {
        todo!()
    }

    fn send_packet<T: SendPacket>(&self, packet: T, addr: IpAddr) -> io::Result<()> {
        let s_addr = SocketAddr::new(addr, 0);

        self.socket
            .send_to(packet.encode().as_ref(), &s_addr.into())?;

        Ok(())
    }
}
