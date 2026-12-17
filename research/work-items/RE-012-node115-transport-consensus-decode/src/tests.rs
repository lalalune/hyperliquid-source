use super::*;
use bincode_fork::{Decode, DecoderImpl as Fork, SliceReader as ForkReader, standard};
use consensus::*;
use std::mem::offset_of;

/// What the fork reports for the sender and the tag of the same bytes.
fn expected(wire: &[u8], limit: usize) -> DecodeError {
    let config = standard().with_limit_bytes(limit as u64);
    let mut fork = Fork::new(ForkReader::new(wire), config);
    match <[u8; 20]>::decode(&mut fork).and_then(|_| fork.read_u32()) {
        Err(error) => error,
        Ok(0..=6) => DecodeError::Other("consensus payload"),
        Ok(found) => DecodeError::UnexpectedVariant {
            type_name: "Msg",
            allowed: &bincode_fork::AllowedEnumVariants::Range { min: 0, max: 6 },
            found,
        },
    }
}

fn cases(blocking: bool) {
    let tags: [&[u8]; 10] = [
        &[0], &[6], &[7], &[250], &[251, 1, 1], &[252, 1, 0, 0, 1], &[253], &[254], &[255], &[6, 9],
    ];
    for tag in tags {
        let wire = [&[3; 20], tag].concat();
        for end in 0..=wire.len() {
            for limit in 0..40 {
                let found = limited_decode::<Signed>(&wire[..end], limit, blocking, "consensus");
                assert_eq!(found.unwrap_err(), expected(&wire[..end], limit), "{tag:?} {end} {limit}");
            }
        }
    }
}

#[test]
fn direct_errors_match_the_fork() {
    cases(false);
}

#[test]
fn blocking_outside_a_runtime_matches() {
    cases(true);
}

#[test]
fn blocking_on_a_worker_matches() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async { tokio::spawn(async { cases(true) }).await.unwrap() });
}

/// Sizes from the stores of 0x2b6aea0 and the offsets in 0x26b0c40, 0x26b1510
/// and 0x26afee0.
#[test]
fn layout() {
    assert_eq!(size_of::<Map<Address, Signature>>(), 32);
    assert_eq!(size_of::<(Address, Signature)>(), 96);
    assert_eq!(size_of::<(Address, (u64, Signature))>(), 104);
    assert_eq!(offset_of!(Tc, timeouts), 0x68);
    assert_eq!((size_of::<Tc>(), size_of::<Justification>()), (0x90, 0xF8));
    assert_eq!((offset_of!(Block, justification), size_of::<Block>()), (0x18, 0x130));
    assert_eq!(offset_of!(Status, head.second), 0x20);
    assert_eq!(offset_of!(Status, third), 0x58);
    assert_eq!(size_of::<Option<Status>>(), 0xF0);
    assert_eq!((size_of::<Msg>(), offset_of!(Signed, sender)), (0x178, 0x178));
    assert_eq!(size_of::<Result<Signed, DecodeError>>(), 400);
}
