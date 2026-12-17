//! Wire shape of the three-byte standard encoding at node #115 0x58235d0.
//! Field names describe the observed operations. The caller's type is unknown.
use crate::{Encode, EncodeError, EncoderImpl, Writer};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct SelectorFrame {
    pub prefix: u8,
    pub selector: u8,
}

impl Encode for SelectorFrame {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.writer().write(&[self.prefix])?;
        if self.selector != 0 {
            1u32.encode(encoder)?;
        } else {
            0u32.encode(encoder)?;
        }
        encoder.writer().write(&[0])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{enc::encode_to_vec_sized, encode_into_slice, standard};

    #[test]
    fn selector_collapses_nonzero_inputs_and_keeps_raw_prefix() {
        for prefix in [0, 250, 251, 255] {
            for selector in 0..=u8::MAX {
                let frame = SelectorFrame { prefix, selector };
                let bytes = encode_to_vec_sized(&frame, standard()).unwrap();
                assert_eq!(bytes, [prefix, u8::from(selector != 0), 0]);
            }
        }
    }

    #[test]
    fn short_sink_keeps_only_completed_fields() {
        let frame = SelectorFrame {
            prefix: 254,
            selector: 2,
        };
        for capacity in 0..3 {
            let mut dst = [0xaa; 3];
            assert_eq!(
                encode_into_slice(frame, &mut dst[..capacity], standard()),
                Err(EncodeError::UnexpectedEnd)
            );
            assert_eq!(dst[..capacity], [254, 1, 0][..capacity]);
            assert!(dst[capacity..].iter().all(|&b| b == 0xaa));
        }
    }
}
