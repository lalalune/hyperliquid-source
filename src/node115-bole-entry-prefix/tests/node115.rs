use node115_bole_entry_prefix::{prefix, Frontier::*, Inputs, LookupLane};
// RE-001-bole-entry-prefix-115 at 0x2c80670.
#[test]
fn first_free_entry_stops_before_later_bad_index() {
    let run = |indices, header, map_len| {
        prefix(Inputs {
            primary: 1,
            primary_len: 2,
            indices,
            occupied: &[0, 1 << 63],
            header,
            map_len,
            auxiliary: 9,
            float_bits: u64::MAX,
        })
    };
    assert_eq!(
        run(&[1, 2, 0], 0, 0),
        Some(SecondaryGuard {
            index: 2,
            length: 2
        })
    );
    assert_eq!(run(&[1, 0, 2], 1 << 63, 0), Some(Returned2));
    for (header, lane) in [(1 << 63, LookupLane::A), (0, LookupLane::B)] {
        assert_eq!(
            run(&[1, 0, 2], header, 1),
            Some(Lookup {
                lane,
                primary: 1,
                secondary: 0,
                auxiliary: 9,
                float_bits: u64::MAX
            })
        );
    }
}
