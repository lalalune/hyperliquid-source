use node115_listener_prefix::Prefix;

/// First body decoder selected by the listener's Msg jump table.
/// Kinds 2, 3 and 4 have different continuations after the shared call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyDecoder {
    Kind0,
    Kind1,
    Kinds2To4,
    Kind5,
    Kind6,
}

/// Active fields of the unexpected-variant error at 0x2b6b1f0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnexpectedVariant {
    pub type_name: &'static str,
    pub allowed: std::ops::RangeInclusive<u32>,
    pub found: u32,
}

/// Select the first body reader without decoding or charging for the body.
/// A successful selection alone says nothing about body validity.
pub fn body_decoder(prefix: &Prefix) -> Result<BodyDecoder, UnexpectedVariant> {
    match prefix.kind {
        0 => Ok(BodyDecoder::Kind0),
        1 => Ok(BodyDecoder::Kind1),
        2..=4 => Ok(BodyDecoder::Kinds2To4),
        5 => Ok(BodyDecoder::Kind5),
        6 => Ok(BodyDecoder::Kind6),
        found => Err(UnexpectedVariant {
            type_name: "Msg",
            allowed: 0..=6,
            found,
        }),
    }
}
