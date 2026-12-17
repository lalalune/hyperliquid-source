//! Target-grounded boundary and adversarial tests for node #115's TCP sender
//! compression plan (RE-012-tcp-compression-plan-115).

use node115_tcp_compression_plan::{Codec, Error, Frame, Plan, plan};

#[test]
fn raw_threshold_and_context_low16_bypass_arms() {
    // input_len <= 1024 always plans Raw with marker 0
    for len in [0u64, 1, 1024] {
        let p = plan(len, 0).unwrap();
        let be = (len as u32).to_be_bytes();
        assert_eq!(
            p,
            Plan::Raw(Frame {
                selected_len: len,
                header: [be[0], be[1], be[2], be[3], 0],
            })
        );
    }

    // low 16 bits == 3998 or 3999 bypass compression even above 1024 (including with non-zero high 16 bits)
    for ctx in [3998u32, 3999u32, 0xABCD_0000 | 3998, 0x1234_0000 | 3999] {
        assert_eq!(
            plan(4096, ctx),
            Ok(Plan::Raw(Frame {
                selected_len: 4096,
                header: [0x00, 0x00, 0x10, 0x00, 0x00],
            }))
        );
    }

    // Raw frame rejects wire lengths exceeding u32::MAX (e.g. bypass arm with huge input_len)
    assert_eq!(plan(u64::from(u32::MAX) + 1, 3998), Err(Error::WireLength));
}

#[test]
fn compress_plan_sizing_codec_cutover_and_inner_prefix_truncation() {
    // Exact lower threshold 1025 -> SmallTable (scratch 8192)
    let Plan::Compress(c1025) = plan(1025, 4000).unwrap() else {
        panic!("expected Compress plan at 1025");
    };
    let q1025 = (1025u64 * 110) / 100; // 1127
    assert_eq!(c1025.allocation_bytes(), q1025 + 24);
    assert_eq!(c1025.sink_capacity(), q1025 + 20);
    assert_eq!(c1025.codec(), Codec::SmallTable);
    assert_eq!(c1025.scratch_bytes(), 8192);
    assert_eq!(c1025.inner_prefix(), 1025u32.to_le_bytes());

    // Exact codec cutover: 65534 -> SmallTable, 65535 -> LargeTable (scratch 16384)
    let Plan::Compress(c65534) = plan(65_534, 0).unwrap() else {
        panic!("expected Compress");
    };
    assert_eq!(c65534.codec(), Codec::SmallTable);
    assert_eq!(c65534.scratch_bytes(), 8192);

    let Plan::Compress(c65535) = plan(65_535, 0).unwrap() else {
        panic!("expected Compress");
    };
    assert_eq!(c65535.codec(), Codec::LargeTable);
    assert_eq!(c65535.scratch_bytes(), 16384);

    // Observed DWORD inner_prefix truncates input_len > u32::MAX independently of finish() wire guard
    let big = (1u64 << 32) + 0x1234_5678;
    let Plan::Compress(cbig) = plan(big, 0).unwrap() else {
        panic!("expected Compress");
    };
    assert_eq!(cbig.inner_prefix(), 0x1234_5678u32.to_le_bytes());
    // If codec writes a huge length that still overflows u32 after min(allocation_bytes), finish returns WireLength
    assert_eq!(cbig.finish(0, u64::from(u32::MAX)), Err(Error::WireLength));
}

#[test]
fn compress_plan_multiply_overflow_and_finish_boundaries() {
    // input_len * 110 overflow
    assert_eq!(plan(u64::MAX / 110 + 1, 0), Err(Error::MultiplyOverflow));
    assert!(plan(u64::MAX / 110, 0).is_ok());

    let Plan::Compress(c) = plan(2000, 0).unwrap() else {
        panic!("expected Compress");
    };
    // allocation_bytes = (2000 * 110 / 100) + 24 = 2224
    assert_eq!(c.allocation_bytes(), 2224);

    // tag == 1 maps to CodecFailure regardless of written value
    assert_eq!(c.finish(1, 0), Err(Error::CodecFailure));
    assert_eq!(c.finish(1, u64::MAX), Err(Error::CodecFailure));

    // written + 4 overflow maps to PrefixOverflow
    assert_eq!(c.finish(0, u64::MAX - 3), Err(Error::PrefixOverflow));
    assert_eq!(c.finish(2, u64::MAX), Err(Error::PrefixOverflow));

    // Normal finish sets marker = 1 and adds 4-byte prefix
    assert_eq!(
        c.finish(0, 500),
        Ok(Frame {
            selected_len: 504,
            header: [0x00, 0x00, 0x01, 0xF8, 0x01],
        })
    );

    // Clamps to allocation_bytes when written + 4 > allocation_bytes
    assert_eq!(
        c.finish(0, 5000),
        Ok(Frame {
            selected_len: 2224,
            header: [0x00, 0x00, 0x08, 0xB0, 0x01],
        })
    );
}
