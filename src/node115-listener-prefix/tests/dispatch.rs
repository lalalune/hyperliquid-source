#[path = "../dispatch.rs"]
mod dispatch;
use dispatch::*;
use node115_listener_prefix::*;

#[test]
fn msg_dispatch_after_framing_distinguishes_bad_kind_from_bad_varint() {
    use BodyDecoder::*;
    for (kind, expected) in [
        (0, Kind0),
        (1, Kind1),
        (2, Kinds2To4),
        (3, Kinds2To4),
        (4, Kinds2To4),
        (5, Kind5),
        (6, Kind6),
    ] {
        let mut bytes = vec![0; 20];
        bytes.extend_from_slice(&[251, kind, 0, 91]);
        // Single LZ4 literal run with a four-byte decoded length.
        let mut wire = (6 + bytes.len() as u32).to_be_bytes().to_vec();
        wire.push(1);
        wire.extend((bytes.len() as u32).to_le_bytes());
        wire.extend([0xf0, bytes.len() as u8 - 15]);
        wire.extend(bytes);
        let Status::Prefix(prefix) = ListenerPrefixReader::new().feed(&wire).status else {
            panic!("expected decoded prefix");
        };
        assert_eq!(body_decoder(&prefix), Ok(expected));
        assert_eq!(prefix.kind, u32::from(kind));
        assert_eq!((prefix.charged, prefix.body()), (24, &[91][..]));
    }
    for found in [7u32, 256, u32::MAX] {
        let mut bytes = vec![0; 20];
        bytes.push(252);
        bytes.extend_from_slice(&found.to_le_bytes());
        let prefix = decode_prefix(bytes).unwrap();
        assert_eq!(
            body_decoder(&prefix),
            Err(UnexpectedVariant {
                type_name: "Msg",
                allowed: 0..=6,
                found,
            })
        );
        assert_eq!((prefix.body_offset, prefix.charged), (25, 24));
    }
    let mut truncated = vec![0; 20];
    truncated.extend_from_slice(&[252, 6]);
    assert!(matches!(
        decode_prefix(truncated).unwrap_err().error,
        PrefixError::Kind(_)
    ));
}
