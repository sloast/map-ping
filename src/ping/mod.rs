use std::{
    fmt, io,
    mem::MaybeUninit,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant, SystemTime},
};

pub mod packet;

use packet::{ICMPEchoReply, ICMPEchoRequest, RecvPacket, SendPacket};
use socket2::{Domain, Protocol, Socket, Type};

#[derive(Debug)]
pub enum IpVer {
    V4,
    V6,
}

pub struct Pinger {
    pub socket: Socket,
}

#[derive(Debug)]
pub struct PingResponse {
    pub addr: IpAddr,
    pub data: ICMPEchoReply,
    pub timestamp: Instant,
}

impl fmt::Display for PingResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} -> id={:#X} seq={}",
            self.addr, self.data.ident, self.data.seq
        )
    }
}

impl Pinger {
    pub fn new(ip_version: IpVer) -> io::Result<Self> {
        let socket = match ip_version {
            IpVer::V4 => Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4)),
            IpVer::V6 => Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6)),
        }?;

        // socket.set_nonblocking(true)?;
        socket.set_read_timeout(Some(Duration::from_secs(1)))?;

        let p = Pinger { socket };

        Ok(p)
    }
    pub fn new_v4() -> io::Result<Self> {
        Self::new(IpVer::V4)
    }
    pub fn new_v6() -> io::Result<Self> {
        Self::new(IpVer::V6)
    }

    fn send_packet<T: SendPacket>(&self, packet: T, addr: IpAddr) -> io::Result<()> {
        let s_addr = SocketAddr::new(addr, 0);

        self.socket
            .send_to(packet.encode().as_ref(), &s_addr.into())?;

        Ok(())
    }

    pub fn recv(&self) -> io::Result<PingResponse> {
        let mut buf = [0u8; 28];
        let res = self.socket.recv_from(unsafe {
            &mut *(&mut buf as *const [u8] as *const [MaybeUninit<u8>] as *mut [MaybeUninit<u8>])
        })?;

        let timestamp = Instant::now();

        Ok(PingResponse {
            addr: res.1.as_socket().unwrap().ip(),
            data: ICMPEchoReply::decode(&buf[20..]).unwrap(),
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
            ICMPEchoRequest {
                ident: 0xAD,
                seq: 0,
            },
            addr,
        )?;

        Ok(())
    }
}
