use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use thiserror::Error;

use super::ping::IpVer;

pub trait IcmpVer {
    const VERSION: IpVer;
    const ICMP_HEADER_LEN: usize;
    const ECHO_REQUEST_TYPE: u8;
    const ECHO_REQUEST_CODE: u8;
    const ECHO_REPLY_TYPE: u8;
    const ECHO_REPLY_CODE: u8;
    const DESTINATION_UNREACHABLE_TYPE: u8;
    const TIME_EXCEEDED_TYPE: u8;
}

pub struct IcmpV4 {}
impl IcmpVer for IcmpV4 {
    const VERSION: IpVer = IpVer::V4;
    const ICMP_HEADER_LEN: usize = 8;
    const ECHO_REQUEST_TYPE: u8 = 8;
    const ECHO_REQUEST_CODE: u8 = 0;
    const ECHO_REPLY_TYPE: u8 = 0;
    const ECHO_REPLY_CODE: u8 = 0;
    const DESTINATION_UNREACHABLE_TYPE: u8 = 3;
    const TIME_EXCEEDED_TYPE: u8 = 11;
}

pub struct IcmpV6 {}
impl IcmpVer for IcmpV6 {
    const VERSION: IpVer = IpVer::V6;
    const ICMP_HEADER_LEN: usize = 4;
    const ECHO_REQUEST_TYPE: u8 = 128;
    const ECHO_REQUEST_CODE: u8 = 0;
    const ECHO_REPLY_TYPE: u8 = 129;
    const ECHO_REPLY_CODE: u8 = 0;
    const DESTINATION_UNREACHABLE_TYPE: u8 = 1;
    const TIME_EXCEEDED_TYPE: u8 = 3;
}

macro_rules! from_bytes {
    ($ty:ty: $bytes:expr) => {
        <$ty>::from_be_bytes($bytes.try_into()?)
    };
}

pub trait SendPacket {
    fn encode<V: IcmpVer>(self, source: IpAddr, dest: IpAddr) -> Vec<u8>;
}

pub trait RecvPacket
where
    Self: Sized,
{
    type Error;
    fn decode<V: IcmpVer>(buf: &[u8]) -> Result<Self, Self::Error>;
}

pub trait Parse
where
    Self: Sized,
{
    type Error;
    fn parse(buf: &[u8]) -> Result<(Self, &[u8]), Self::Error>;
}

#[derive(Debug, Clone)]
pub enum IcmpMessage {
    EchoReply(IcmpEchoReply),
    DestinationUnreachable(u8, IpAddr),
    TimeExceeded(u8, IpAddr),
}

#[derive(Debug, Error)]
pub enum IcmpDecodeError {
    #[error("Invalid Length: {0}")]
    LengthError(usize),
    #[error("Invalid Type: {0:?}")]
    WrongType((u8, u8)),
    #[error("Invalid IP Header in payload: {0}")]
    IpHeaderError(#[from] IpHeaderError),
    #[error(transparent)]
    TryFromSlice(#[from] std::array::TryFromSliceError),
    #[error("Ignored packet type")]
    Ignored((u8, u8)),
}

impl RecvPacket for IcmpMessage {
    type Error = IcmpDecodeError;

    fn decode<V: IcmpVer>(buf: &[u8]) -> Result<Self, Self::Error> {
        if buf.len() < V::ICMP_HEADER_LEN {
            return Err(IcmpDecodeError::LengthError(buf.len()));
        }
        let (type_, code) = (buf[0], buf[1]);
        let payload = &buf[V::ICMP_HEADER_LEN..];

        macro_rules! dest {
            () => {
                IpHeader::parse(payload)?.0.dest
            };
        }

        Ok(
            if type_ == V::ECHO_REPLY_TYPE && code == V::ECHO_REPLY_CODE {
                if buf.len() < 8 {
                    return Err(IcmpDecodeError::LengthError(buf.len()));
                }
                let mut pkt = IcmpEchoReply {
                    ident: from_bytes!(u16: buf[4..6]),
                    seq: from_bytes!(u16: buf[6..8]),
                    payload: Vec::new(),
                };
                if !payload.is_empty() {
                    pkt.payload.extend_from_slice(payload);
                }
                IcmpMessage::EchoReply(pkt)
            } else if type_ == V::DESTINATION_UNREACHABLE_TYPE {
                IcmpMessage::DestinationUnreachable(code, dest!())
            } else if type_ == V::TIME_EXCEEDED_TYPE {
                IcmpMessage::TimeExceeded(code, dest!())
            } else if type_ == V::ECHO_REQUEST_TYPE {
                return Err(IcmpDecodeError::Ignored((type_, code)));
            } else {
                return Err(IcmpDecodeError::WrongType((type_, code)));
            },
        )
    }
}

#[derive(Debug)]
pub struct Datagram {
    pub header: IpHeader,
    pub message: IcmpMessage,
}

#[derive(Debug, Error)]
pub enum DatagramDecodeError {
    #[error("IP Header Error: {0}")]
    IpHeader(#[from] IpHeaderError),
    #[error("ICMP Error: {0}")]
    Icmp(#[from] IcmpDecodeError),
}

impl RecvPacket for Datagram {
    type Error = DatagramDecodeError;

    #[inline]
    fn decode<V: IcmpVer>(buf: &[u8]) -> Result<Self, Self::Error> {
        let (header, rem) = IpHeader::parse(buf)?;
        let message = IcmpMessage::decode::<V>(rem)?;
        Ok(Datagram { header, message })
    }
}

#[derive(Debug)]
pub struct IpHeader {
    pub version: IpVer,
    pub source: IpAddr,
    pub dest: IpAddr,
    pub content_length: u16,
}

#[derive(Debug, Error)]
pub enum IpHeaderError {
    #[error("Unsupported IP version: {0}")]
    Version(u8),
    #[error("Header Length: {0}")]
    Length(usize),
    #[error(transparent)]
    TryFromSlice(#[from] std::array::TryFromSliceError),
}

macro_rules! parse_ip {
    (V4: $bytes:expr) => {
        parse_ip!(Ipv4Addr, u32, $bytes)
    };
    (V6: $bytes:expr) => {
        parse_ip!(Ipv6Addr, u128, $bytes)
    };
    ($ipv:ty, $ty:ty, $bytes:expr) => {
        <$ipv>::from_bits(from_bytes!($ty: $bytes)).into()
    };
}

impl Parse for IpHeader {
    type Error = IpHeaderError;

    fn parse(buf: &[u8]) -> Result<(Self, &[u8]), Self::Error> {
        if buf.is_empty() {
            return Err(IpHeaderError::Length(buf.len()));
        }
        Ok(match buf[0] >> 4 {
            4 => (
                IpHeader {
                    version: IpVer::V4,
                    source: parse_ip!(V4: buf[12..16]),
                    dest: parse_ip!(V4: buf[16..20]),
                    content_length: from_bytes!(u16: buf[2..4]) - 20,
                },
                &buf[20..],
            ),
            6 => (
                IpHeader {
                    version: IpVer::V6,
                    source: parse_ip!(V6: buf[8..24]),
                    dest: parse_ip!(V6: buf[24..40]),
                    content_length: from_bytes!(u16: buf[4..6]),
                },
                &buf[40..],
            ),
            v => return Err(IpHeaderError::Version(v)),
        })
    }
}

#[derive(Debug, Clone)]
pub struct IcmpEchoRequest {
    pub ident: u16,
    pub seq: u16,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct IcmpEchoReply {
    pub ident: u16,
    pub seq: u16,
    pub payload: Vec<u8>,
}

impl SendPacket for &IcmpEchoRequest {
    fn encode<V: IcmpVer>(self, source: IpAddr, dest: IpAddr) -> Vec<u8> {
        let mut buf = Vec::with_capacity(V::ICMP_HEADER_LEN + self.payload.len());

        buf.push(V::ECHO_REQUEST_TYPE);
        buf.push(V::ECHO_REQUEST_CODE);
        buf.extend([0, 0]);
        buf.extend_from_slice(&[
            (self.ident >> 8) as u8,
            self.ident as u8,
            (self.seq >> 8) as u8,
            self.seq as u8,
        ]);
        buf.extend_from_slice(&self.payload);

        let chksum = match V::VERSION {
            IpVer::V4 => {
                let mut chksum = 0;
                for i in [0, 4, 6] {
                    chksum =
                        ones_complement_add(chksum, ((buf[i] as u16) << 8) + buf[i + 1] as u16);
                }

                !chksum
            }
            IpVer::V6 => {
                macro_rules! as_v6 {
                    ($ip:expr) => {
                        match $ip {
                            IpAddr::V4(_) => panic!("Invalid ipv6: {}", $ip),
                            IpAddr::V6(x) => x,
                        }
                    };
                }

                let mut pseudo_header = [0u8; 16 + 16 + 8];
                pseudo_header[0..16].copy_from_slice(&as_v6!(source).octets());
                pseudo_header[16..32].copy_from_slice(&as_v6!(dest).octets());
                pseudo_header[32..36].copy_from_slice(&(buf.len() as u32).to_be_bytes());
                pseudo_header[39] = 58;

                !pseudo_header
                    .chunks(2)
                    .chain(buf.chunks(2))
                    .map(|x| u16::from_be_bytes([x[0], x.get(1).cloned().unwrap_or(0)]))
                    .reduce(ones_complement_add)
                    .unwrap()
            }
        };

        buf[2] = (chksum >> 8) as u8;
        buf[3] = chksum as u8;

        buf
    }
}

fn ones_complement_add(a: u16, b: u16) -> u16 {
    let s = a as u32 + b as u32;
    (s as u16) + ((s >> 16) as u16)
}
