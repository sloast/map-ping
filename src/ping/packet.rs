const ECHO_REQUEST_TYPE_V4: u8 = 8;
const ECHO_REQUEST_CODE_V4: u8 = 0;
const ECHO_REPLY_TYPE_V4: u8 = 0;
const ECHO_REPLY_CODE_V4: u8 = 0;

pub trait SendPacket {
    fn encode(&self) -> impl AsRef<[u8]>;
}

pub trait RecvPacket
where
    Self: Sized,
{
    type Error;
    fn decode(buf: &[u8]) -> Result<Self, Self::Error>;
}

// pub struct ICMPPacket<'a> {
//     header: ICMPHeader,
//     payload: &'a [u8],
// }

#[derive(Debug, Clone, Copy)]
pub struct ICMPHeader {
    type_: u8,
    code: u8,
    extra_fields: [u8; 4],
}

impl SendPacket for ICMPHeader {
    #[inline]
    #[allow(refining_impl_trait)]
    fn encode(&self) -> [u8; 8] {
        let mut buf = [0; 8];
        buf[0] = self.type_;
        buf[1] = self.code;
        buf[4..8].copy_from_slice(&self.extra_fields);

        let mut chksum = 0;
        for i in [0, 4, 6] {
            chksum += ((buf[i] as u16) << 8) + buf[i + 1] as u16;
        }

        let cmpl = !chksum;

        buf[2] = (cmpl >> 8) as u8;
        buf[3] = cmpl as u8;

        buf
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ICMPEchoRequest {
    pub ident: u16,
    pub seq: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct ICMPEchoReply {
    pub ident: u16,
    pub seq: u16,
}

impl SendPacket for ICMPEchoRequest {
    #[inline]
    fn encode(&self) -> impl AsRef<[u8]> {
        ICMPHeader::from(*self).encode()
    }
}

impl From<ICMPEchoRequest> for ICMPHeader {
    #[inline]
    fn from(value: ICMPEchoRequest) -> Self {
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

impl RecvPacket for ICMPHeader {
    type Error = ();

    #[inline]
    fn decode(buf: &[u8]) -> Result<Self, Self::Error> {
        if buf.len() == 8 {
            Ok(ICMPHeader {
                type_: buf[0],
                code: buf[1],
                extra_fields: buf[4..8].try_into().unwrap(),
            })
        } else {
            Err(())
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
        })
    }
}

#[derive(Debug)]
pub enum DecodeEchoReplyError {
    HeaderError(<ICMPHeader as RecvPacket>::Error),
    WrongType(<ICMPEchoReply as TryFrom<ICMPHeader>>::Error),
}

impl RecvPacket for ICMPEchoReply {
    type Error = DecodeEchoReplyError;

    #[inline]
    fn decode(buf: &[u8]) -> Result<Self, Self::Error> {
        ICMPHeader::decode(buf)
            .map_err(DecodeEchoReplyError::HeaderError)?
            .try_into()
            .map_err(DecodeEchoReplyError::WrongType)
    }
}
