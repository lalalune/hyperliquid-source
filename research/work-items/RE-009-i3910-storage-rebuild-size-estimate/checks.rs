#[path = "recovered.rs"]
mod recovered;
use recovered::*;
fn state() -> EstimateState {
    EstimateState {
        interval: 16,
        share_keys: 0,
        delta: 0,
        reserved_06: [0; 58],
        estimate: 8,
        counter: 0,
        reserved_4c: [0; 36],
        utilization: 0.0,
        buckets: 0.0,
        annex: 0,
    }
}
fn run(s: &EstimateState, k: u64, v: u64) -> u64 {
    estimate_after_kv(
        s,
        &LengthSlice {
            data: std::ptr::null(),
            len: k,
        },
        &LengthSlice {
            data: std::ptr::null(),
            len: v,
        },
    )
}
#[test]
fn layout() {
    assert_eq!(std::mem::offset_of!(EstimateState, estimate), 0x40);
    assert_eq!(std::mem::offset_of!(EstimateState, counter), 0x48);
    assert_eq!(std::mem::offset_of!(EstimateState, utilization), 0x70);
    assert_eq!(std::mem::offset_of!(EstimateState, buckets), 0x78);
    assert_eq!(std::mem::offset_of!(EstimateState, annex), 0x80);
    assert_eq!(std::mem::offset_of!(LengthSlice, len), 8);
}
#[test]
fn explicit_branches() {
    let mut s = state();
    assert_eq!(run(&s, 0, 0), 14);
    assert_eq!(run(&s, 127, 128), 270);
    s.delta = 1;
    assert_eq!(run(&s, 127, 129), 204);
    assert_eq!(run(&s, 128, 129), 206);
    s.delta = 2;
    assert_eq!(run(&s, 127, 129), 204);
    assert_eq!(run(&s, 128, 129), 208);
    s.counter = 16;
    assert_eq!(run(&s, 128, 129), 277);
    s.counter = i32::MIN;
    s.interval = i32::MAX;
    assert_eq!(run(&s, 0, 0), 13);
    s.counter = i32::MAX;
    s.interval = i32::MIN;
    assert_eq!(run(&s, 0, 0), 18);
}
#[test]
fn full_width_and_wrapping() {
    let mut s = state();
    for bits in (7..64).step_by(7) {
        let n = 1u64 << bits;
        assert_eq!(run(&s, n, 0).wrapping_sub(run(&s, n - 1, 0)), 2);
        assert_eq!(run(&s, 0, n).wrapping_sub(run(&s, 0, n - 1)), 2);
    }
    assert_eq!(run(&s, u64::MAX, u64::MAX), 30);
    s.estimate = u64::MAX;
    assert_eq!(run(&s, 0, 0), 5);
}
#[test]
fn annex_conversion() {
    let mut s = state();
    s.annex = 255;
    s.utilization = 1.0;
    for (b, extra) in [
        (0.0, 3),
        (2.9, 5),
        (-1.0, 65537),
        (65536.0, 3),
        (65535.0, 65537),
        (-2147483648.0, 3),
        (2147483647.0, 65537),
        (2147483648.0, 3),
        (f64::NAN, 3),
        (f64::INFINITY, 3),
        (f64::NEG_INFINITY, 3),
    ] {
        s.buckets = b;
        assert_eq!(run(&s, 0, 0), 14 + extra, "{b}");
    }
    s.buckets = 123.0;
    for r in [0.0, -0.0, -1.0, f64::NAN, f64::NEG_INFINITY] {
        s.utilization = r;
        assert_eq!(run(&s, 0, 0), 14);
    }
    s.utilization = f64::INFINITY;
    assert_eq!(run(&s, 0, 0), 139);
    s.annex = 0;
    assert_eq!(run(&s, 0, 0), 14);
}
#[test]
fn cartesian_branch_controls() {
    // Separate closed-form bit-width oracle, no loop shared with implementation.
    let sizes = [
        0,
        1,
        126,
        127,
        128,
        129,
        16383,
        16384,
        u32::MAX as u64,
        1u64 << 32,
        1u64 << 63,
        u64::MAX,
    ];
    let width = |n: u64| u64::from((64 - n.leading_zeros()).max(1).div_ceil(7));
    for flag in [0, 1, 2, 255] {
        for counter in [i32::MIN, 15, 16, 17, i32::MAX] {
            let mut s = state();
            s.delta = flag;
            s.counter = counter;
            for k in sizes {
                for v in sizes {
                    let restart = counter >= 16;
                    let partial = flag != 0 && !restart;
                    let overhead = if restart { 8 } else { 4 };
                    let value_width = if partial && (k < 128 || flag == 1) {
                        0
                    } else {
                        width(v)
                    };
                    let expected = (8u64)
                        .wrapping_add(k)
                        .wrapping_add(if partial { v / 2 } else { v })
                        .wrapping_add(overhead + width(k) + value_width);
                    assert_eq!(
                        run(&s, k, v),
                        expected,
                        "flag={flag} count={counter} k={k} v={v}"
                    );
                }
            }
        }
    }
}
