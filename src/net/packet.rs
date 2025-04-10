use derive_enum_from_into::EnumFrom;
use thiserror::Error;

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

#[derive(Debug, Clone, Copy)]
pub struct ICMPHeader {
    type_: u8,
    code: u8,
    extra_fields: [u8; 4],
}

impl SendPacket for &ICMPHeader {
    #[inline]
    #[allow(refining_impl_trait)]
    fn encode(self) -> impl AsRef<[u8]> {
        let mut buf = Vec::new();
        self.encode_vec(&mut buf);
        buf
    }
}

impl ICMPHeader {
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

impl RecvPacket for ICMPHeader {
    type Error = usize;

    #[inline]
    fn decode(buf: &[u8]) -> Result<Self, Self::Error> {
        if buf.len() == 8 {
            Ok(ICMPHeader {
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
pub struct ICMPEchoRequest<'a> {
    pub ident: u16,
    pub seq: u16,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone)]
pub struct ICMPEchoReply {
    pub ident: u16,
    pub seq: u16,
    pub payload: Vec<u8>,
}

impl SendPacket for &ICMPEchoRequest<'_> {
    fn encode(self) -> impl AsRef<[u8]> {
        let mut buf = Vec::with_capacity(ICMP_HEADER_LEN + self.payload.len());
        ICMPHeader::from(self).encode_vec(&mut buf);
        buf.extend_from_slice(self.payload);
        buf
    }
}

impl From<&ICMPEchoRequest<'_>> for ICMPHeader {
    #[inline]
    fn from(value: &ICMPEchoRequest) -> Self {
        ICMPHeader {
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

impl TryFrom<ICMPHeader> for ICMPEchoReply {
    type Error = (u8, u8);

    #[inline]
    fn try_from(value: ICMPHeader) -> Result<Self, Self::Error> {
        if value.type_ != ECHO_REPLY_TYPE_V4 || value.code != ECHO_REPLY_CODE_V4 {
            return Err((value.type_, value.code));
        }

        Ok(ICMPEchoReply {
            ident: ((value.extra_fields[0] as u16) << 8) + value.extra_fields[1] as u16,
            seq: ((value.extra_fields[2] as u16) << 8) + value.extra_fields[3] as u16,
            payload: Vec::new(),
        })
    }
}

#[derive(Debug, Error, EnumFrom)]
pub enum DecodeEchoReplyError {
    #[error("Header Length: {0}")]
    HeaderError(<ICMPHeader as RecvPacket>::Error),
    #[error("WrongType: {0:?}")]
    WrongType(<ICMPEchoReply as TryFrom<ICMPHeader>>::Error),
}

impl RecvPacket for ICMPEchoReply {
    type Error = DecodeEchoReplyError;

    fn decode(buf: &[u8]) -> Result<Self, Self::Error> {
        let mut pkt: ICMPEchoReply = ICMPHeader::decode(&buf[..ICMP_HEADER_LEN])?.try_into()?;
        if buf.len() > ICMP_HEADER_LEN {
            pkt.payload.extend_from_slice(&buf[ICMP_HEADER_LEN..])
        }
        Ok(pkt)
    }
}
