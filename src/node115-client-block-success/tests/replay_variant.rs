//! RE-005 #3907. Offline projection of the invalid ClientBlockWireOrTx arm.
//! Only the diagnostic is modeled. Callbacks stand in for the other paths.
#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(C)]
pub struct Allowed {
    kind: u64,
    first: u32,
    last: u32,
}

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(C)]
pub struct Variant {
    tag: u8,
    found: u32,
    name: &'static str,
    allowed: &'static Allowed,
}

type Child = fn(&mut &[u8]) -> Variant;

#[unsafe(no_mangle)]
pub fn replay_dispatch(
    input: &mut &[u8],
    read: fn(&mut &[u8]) -> Result<u32, Variant>,
    block: Child,
    tx: Child,
) -> Variant {
    match read(input) {
        Ok(0) => block(input),
        Ok(1) => tx(input),
        Ok(found) => Variant {
            tag: 5,
            found,
            name: "ClientBlockWireOrTx",
            allowed: &Allowed {
                kind: 0,
                first: 0,
                last: 1,
            },
        },
        Err(error) => error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_client_block_success::{
        Error, FrameError, ReplayError, ReplayPayload, decode_replay_frame,
    };
    use node115_u32_varint::{ReadError, read_u32};

    fn read(input: &mut &[u8]) -> Result<u32, Variant> {
        Ok(read_u32(input, 1, 4, &mut 0).unwrap())
    }

    fn unexpected(_: &mut &[u8]) -> Variant {
        panic!("invalid tag reached a child decoder")
    }

    #[test]
    fn rejected_tags_preserve_all_bits_and_the_suffix() {
        for value in 2..=250u32 {
            check(&[value as u8], value);
        }
        for value in [2, 250, 251, 65535, 65536, u32::MAX] {
            if let Ok(short) = u16::try_from(value) {
                check(&[&[251][..], &short.to_le_bytes()].concat(), value);
            }
            check(&[&[252][..], &value.to_le_bytes()].concat(), value);
        }
    }

    fn check(prefix: &[u8], found: u32) {
        let suffix = [0xfe, 0xff, 0x01, 0x00];
        let bytes = [prefix, &suffix].concat();
        let mut input = bytes.as_slice();
        let diagnostic = replay_dispatch(&mut input, read, unexpected, unexpected);
        assert_eq!(diagnostic.found, found);
        assert_eq!(diagnostic.tag, 5);
        assert_eq!(diagnostic.name, "ClientBlockWireOrTx");
        assert_eq!((diagnostic.allowed.first, diagnostic.allowed.last), (0, 1));
        assert_eq!(input, suffix);

        let mut frame = bytes.as_slice();
        let mut charged = 7;
        assert_eq!(
            decode_replay_frame(&mut frame, 11, &mut charged),
            Err(FrameError::Replay(ReplayError::InvalidTag(
                diagnostic.found
            )))
        );
        assert_eq!((frame, charged), (input, 11));
    }

    #[test]
    fn tag_mutation_and_budget_precedence() {
        let mut valid = &[252, 1, 0, 0, 0, 0][..];
        assert_eq!(
            decode_replay_frame(&mut valid, 12, &mut 0),
            Ok(ReplayPayload::Tx(vec![]))
        );
        assert!(valid.is_empty());
        let corrupt = &[252, 1, 0, 0, 128, 0][..];
        let mut input = corrupt;
        let mut charged = 0;
        assert_eq!(
            decode_replay_frame(&mut input, 3, &mut charged),
            Err(FrameError::Replay(ReplayError::Decode(Error::U32(
                ReadError::Limit
            ))))
        );
        assert_eq!((input, charged), (corrupt, 4));
        assert_eq!(
            decode_replay_frame(&mut input, 8, &mut charged),
            Err(FrameError::Replay(ReplayError::InvalidTag(0x80000001)))
        );
        assert_eq!((input, charged), (&[0][..], 8));
    }
}
