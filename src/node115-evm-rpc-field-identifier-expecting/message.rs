//! Buffered JsonRpcError message, node #115 0x16fe790..0x16fe91b.
#![forbid(unsafe_code)]

/// The caller resolves the active slice. Text variants already carry a UTF-8 invariant.
#[derive(Clone, Copy)]
pub enum Message<'a> {
    String(&'a String),
    Str(&'a str),
    ByteBuf(&'a Vec<u8>),
    Bytes(&'a [u8]),
    Other,
}

#[derive(Debug, PartialEq, Eq)]
pub enum MessageError<'a> {
    InvalidType,
    InvalidBytes(&'a [u8]),
}

impl<'a> Message<'a> {
    /// The result owns a fresh copy even for a buffered String.
    pub fn decode(self) -> Result<String, MessageError<'a>> {
        let text = match self {
            Self::String(s) => s.as_str(),
            Self::Str(s) => s,
            Self::ByteBuf(b) => {
                core::str::from_utf8(b).map_err(|_| MessageError::InvalidBytes(b))?
            }
            Self::Bytes(b) => core::str::from_utf8(b).map_err(|_| MessageError::InvalidBytes(b))?,
            Self::Other => return Err(MessageError::InvalidType),
        };
        Ok(text.to_owned())
    }
}
