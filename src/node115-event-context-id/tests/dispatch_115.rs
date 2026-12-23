#[path = "../dispatch.rs"]
mod dispatch;
#[path = "../paired.rs"]
mod paired;
use dispatch::{dispatch, OutsideTable, Route};
use paired::PairedState;

#[test]
fn indexed_receivers() {
    let mut state = [0xa5; 0x170b];
    let record = [0; 0x60];
    for offset in [0x7c8, 0x1338] {
        let base = u64::MAX - 8;
        state[offset..offset + 8].copy_from_slice(&base.to_le_bytes());
        for key in [
            0u64,
            1,
            9999,
            10000,
            10001,
            19999,
            20000,
            1 << 63,
            u64::MAX - 1,
            u64::MAX,
        ] {
            // #115 unsigned MUL high half followed by SHR 11.
            let index = ((key as u128 * 0x346dc5d63886594b) >> 75) as u64;
            for length in [0, index, index + 1, u64::MAX] {
                state[offset + 8..offset + 16].copy_from_slice(&length.to_le_bytes());
                let view = if offset == 0x7c8 {
                    PairedState::ModeB9a(state[..0xb9b].try_into().unwrap())
                } else {
                    PairedState::Mode170a(&state)
                };
                let result = dispatch(&record, view, Route::Indexed { key }, [0; 32]);
                if index < length {
                    assert_eq!(result.unwrap().receiver, base.wrapping_add(index * 1296));
                } else {
                    assert_eq!(result, Err(OutsideTable { index, length }));
                }
            }
        }
        state.fill(0xa5);
    }
}

#[test]
fn forwarded_lanes() {
    let mut state = [0; 0xb9b];
    let mut record = [0; 0x60];
    let high = 1u64 << 63;
    let previous = std::array::from_fn(|i| i as u8 + 1);
    for kind in [0, high - 1, high, high + 1, u64::MAX] {
        record[..8].copy_from_slice(&kind.to_le_bytes());
        for tag in [0, 1] {
            state[0] = tag;
            let call = dispatch(
                &record,
                PairedState::ModeB9a(&state),
                Route::Inline {
                    state_address: 0x1200,
                },
                previous,
            )
            .unwrap();
            assert_eq!(call.receiver, 0x1280);
            assert_eq!(call.companion, kind >= high);
            assert_eq!(call.context[0], u8::from(kind <= high));
            if kind > high {
                assert_eq!(call.context[1..], previous);
            } else if tag == 0 {
                assert_eq!(call.context[1..], [0; 32]);
            } else {
                // m0_zero from the existing emulation packet.
                assert_eq!(
                    call.context[1..],
                    [
                        0xcc, 0xf2, 0x92, 0xd5, 0xde, 0x8b, 0xaa, 0x2b, 0xce, 0x6c, 0, 0, 0, 0x80,
                        0x4f, 0xe1, 0xdd, 0x2d, 0xaa, 0xbb, 0x79, 0x8e, 0xc8, 0xfd, 0x70, 0xbb,
                        0x3e, 0x28, 0x9d, 0x8f, 0x84, 0x16
                    ]
                );
            }
        }
    }
}
