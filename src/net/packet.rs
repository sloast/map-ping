use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use derive_enum_from_into::EnumFrom;
use thiserror::Error;

use super::ping::IpVer;

const ICMP_HEADER_LEN: usize = 8;

const ECHO_REQUEST_TYPE_V4: u8 = 8;
const ECHO_REQUEST_CODE_V4: u8 = 0;
const ECHO_REPLY_TYPE_V4: u8 = 0;
const ECHO_REPLY_CODE_V4: u8 = 0;

pub trait SendPacket {
    fn encode(self) -> impl AsRef<[u8]>;
}

pub trait RecvPacket
where
    Self: Sized,
{
    type Error;
    fn decode(buf: &[u8]) -> Result<Self, Self::Error>;
}

pub trait Parse
where
    Self: Sized,
{
    type Error;
    fn parse(buf: &[u8]) -> Result<(Self, &[u8]), Self::Error>;
}

#[derive(Debug)]
pub enum IcmpMessage {
    EchoRequest(IcmpEchoRequest),
    EchoReply(IcmpEchoReply),
    DestinationUnreachable(u8, IpAddr),
    RedirectMessage(u8),
    TimeExceeded(u8, IpAddr),
}

#[derive(Debug, Error, EnumFrom)]
pub enum IcmpDecodeError {
    #[error("Header Length: {0}")]
    HeaderError(usize),
    #[error("Invalid Type: {0:?}")]
    WrongType((u8, u8)),
    #[error("Invalid IP Header in payload: {0}")]
    IpHeaderError(IpHeaderError),
}

impl RecvPacket for IcmpMessage {
    type Error = IcmpDecodeError;

    fn decode(buf: &[u8]) -> Result<Self, Self::Error> {
        let header = IcmpHeader::decode(&buf[..ICMP_HEADER_LEN])?;
        let payload = &buf[ICMP_HEADER_LEN..];

        macro_rules! dest {
            () => {
                IpHeader::parse(payload)?.0.dest
            };
        }

        Ok(match (header.type_, header.code) {
            (0, 0) => {
                let mut pkt = IcmpEchoReply::try_from(header).unwrap();
                if buf.len() > ICMP_HEADER_LEN {
                    pkt.payload.extend_from_slice(payload);
                }
                IcmpMessage::EchoReply(pkt)
            }
            (3, c) => IcmpMessage::DestinationUnreachable(c, dest!()),
            (5, c) => IcmpMessage::RedirectMessage(c),
            (11, c) => IcmpMessage::TimeExceeded(c, dest!()),
            x => return Err(IcmpDecodeError::WrongType(x)),
        })

        // if buf.len() > ICMP_HEADER_LEN {
        //     pkt.payload
        // }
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
    fn decode(buf: &[u8]) -> Result<Self, Self::Error> {
        let (header, rem) = IpHeader::parse(buf)?;
        let message = IcmpMessage::decode(rem)?;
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
    Other(#[from] anyhow::Error),
    #[error(transparent)]
    TryFromSlice(#[from] std::array::TryFromSliceError),
}

macro_rules! from_bytes {
    ($ty:ty: $bytes:expr) => {
        <$ty>::from_be_bytes($bytes.try_into()?)
    };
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

#[derive(Debug, Clone, Copy)]
pub struct IcmpHeader {
    type_: u8,
    code: u8,
    extra_fields: [u8; 4],
}

impl SendPacket for &IcmpHeader {
    #[inline]
    #[allow(refining_impl_trait)]
    fn encode(self) -> impl AsRef<[u8]> {
        let mut buf = Vec::new();
        self.encode_vec(&mut buf);
        buf
    }
}

impl IcmpHeader {
    #[inline]
    fn encode_vec(&self, buf: &mut Vec<u8>) {
        buf.push(self.type_);
        buf.push(self.code);
        buf.extend([0, 0]);
        buf.extend_from_slice(&self.extra_fields);

        let mut chksum = 0;
        for i in [0, 4, 6] {
            chksum += ((buf[i] as u16) << 8) + buf[i + 1] as u16;
        }

        let cmpl = !chksum;

        buf[2] = (cmpl >> 8) as u8;
        buf[3] = cmpl as u8;
    }
}

impl RecvPacket for IcmpHeader {
    type Error = usize;

    #[inline]
    fn decode(buf: &[u8]) -> Result<Self, Self::Error> {
        if buf.len() == 8 {
            Ok(IcmpHeader {
                type_: buf[0],
                code: buf[1],
                extra_fields: buf[4..8].try_into().unwrap(),
            })
        } else {
            Err(buf.len())
        }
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
    fn encode(self) -> impl AsRef<[u8]> {
        let mut buf = Vec::with_capacity(ICMP_HEADER_LEN + self.payload.len());
        IcmpHeader::from(self).encode_vec(&mut buf);
        buf.extend_from_slice(&self.payload);
        buf
    }
}

impl From<&IcmpEchoRequest> for IcmpHeader {
    #[inline]
    fn from(value: &IcmpEchoRequest) -> Self {
        IcmpHeader {
            type_: ECHO_REQUEST_TYPE_V4,
            code: ECHO_REQUEST_CODE_V4,
            extra_fields: [
                (value.ident >> 8) as u8,
                value.ident as u8,
                (value.seq >> 8) as u8,
                value.seq as u8,
            ],
        }
    }
}

impl TryFrom<IcmpHeader> for IcmpEchoReply {
    type Error = (u8, u8);

    #[inline]
    fn try_from(value: IcmpHeader) -> Result<Self, Self::Error> {
        if value.type_ != ECHO_REPLY_TYPE_V4 || value.code != ECHO_REPLY_CODE_V4 {
            return Err((value.type_, value.code));
        }

        Ok(IcmpEchoReply {
            ident: ((value.extra_fields[0] as u16) << 8) + value.extra_fields[1] as u16,
            seq: ((value.extra_fields[2] as u16) << 8) + value.extra_fields[3] as u16,
            payload: Vec::new(),
        })
    }
}

#[derive(Debug, Error, EnumFrom)]
pub enum DecodeEchoReplyError {
    #[error("Header Length: {0}")]
    HeaderError(<IcmpHeader as RecvPacket>::Error),
    #[error("WrongType: {0:?}")]
    WrongType(<IcmpEchoReply as TryFrom<IcmpHeader>>::Error),
}

impl RecvPacket for IcmpEchoReply {
    type Error = DecodeEchoReplyError;

    fn decode(buf: &[u8]) -> Result<Self, Self::Error> {
        let mut pkt: IcmpEchoReply = IcmpHeader::decode(&buf[..ICMP_HEADER_LEN])?.try_into()?;
        if buf.len() > ICMP_HEADER_LEN {
            pkt.payload.extend_from_slice(&buf[ICMP_HEADER_LEN..])
        }
        Ok(pkt)
    }
}
