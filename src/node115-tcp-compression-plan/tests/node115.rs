use node115_tcp_compression_plan::{plan, Codec::*, Error::*, Frame, Plan::*};
// Sender 0x2b7a290. No codec or socket is invoked.
#[test]
fn low_word_bypasses_and_selected_lengths_have_distinct_endian() {
    for low in [3998, 3999] {
        assert_eq!(
            plan(1025, 0xabcd0000 | low),
            Ok(Raw(Frame {
                selected_len: 1025,
                header: [0, 0, 4, 1, 0]
            }))
        );
    }
    assert!(matches!(plan(1024, 0), Ok(Raw(_))));
    let Compress(p) = plan(1025, 4000).unwrap() else {
        panic!()
    };
    assert_eq!(
        (p.allocation_bytes(), p.sink_capacity(), p.inner_prefix()),
        (1151, 1147, [1, 4, 0, 0])
    );
    assert_eq!(
        p.finish(0, 1200),
        Ok(Frame {
            selected_len: 1151,
            header: [0, 0, 4, 127, 1]
        })
    );
    assert_eq!(p.finish(1, u64::MAX), Err(CodecFailure));
    assert_eq!(p.finish(0, u64::MAX), Err(PrefixOverflow));
}
#[test]
fn table_split_and_independent_width_guards() {
    for (n, codec, size) in [(65534, SmallTable, 8192), (65535, LargeTable, 16384)] {
        let Compress(p) = plan(n, 0).unwrap() else {
            panic!()
        };
        assert_eq!((p.codec(), p.scratch_bytes()), (codec, size));
    }
    let Compress(p) = plan(1 << 32, 0).unwrap() else {
        panic!()
    };
    assert_eq!(p.inner_prefix(), [0; 4]);
    assert_eq!(p.finish(0, (1 << 32) - 4), Err(WireLength));
    assert_eq!(plan(u64::MAX / 110 + 1, 0), Err(MultiplyOverflow));
}
