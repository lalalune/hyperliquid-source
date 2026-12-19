use bincode_fork::{DecodeError, decode_from_slice, standard};
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn zst_containers_respect_byte_limit() {
    let huge = [252u8, 0x80, 0x96, 0x98, 0x00];
    let max_len = [253u8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    let cfg = standard().with_limit_bytes(16);

    assert!(matches!(
        decode_from_slice::<Vec<()>>(&huge, cfg),
        Err(DecodeError::LimitExceeded)
    ));
    assert!(matches!(
        decode_from_slice::<Vec<()>>(&max_len, cfg),
        Err(DecodeError::LimitExceeded)
    ));
    assert!(matches!(
        decode_from_slice::<BTreeSet<()>>(&huge, cfg),
        Err(DecodeError::LimitExceeded)
    ));
    assert!(matches!(
        decode_from_slice::<BTreeMap<(), ()>>(&huge, cfg),
        Err(DecodeError::LimitExceeded)
    ));
    assert_eq!(decode_from_slice::<Vec<()>>(&[0], cfg), Ok((vec![], 1)));
    assert_eq!(
        decode_from_slice::<Vec<()>>(&[3], cfg),
        Ok((vec![(), (), ()], 1))
    );
}
