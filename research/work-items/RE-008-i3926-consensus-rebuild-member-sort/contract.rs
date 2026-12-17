mod member_scratch;
use member_scratch::{
    member_sort_plan, MemberCapacityOverflow, MemberScratch,
};

#[test]
fn native_dispatch_and_stack_boundaries() {
    for n in [0, 1, 20, 21, 63, 64, 65, 203, 204, 205, 206] {
        let plan = member_sort_plan(n).unwrap();
        assert_eq!(plan.eager, n < 65);
        assert_eq!(
            plan.scratch,
            if n <= 204 {
                MemberScratch::Stack { slots: 204 }
            } else {
                MemberScratch::Heap {
                    slots: n,
                    bytes: n * 20,
                }
            }
        );
    }
}

#[test]
fn cap_and_half_length_intersections() {
    for (n, expected) in [
        (399_999, 399_999),
        (400_000, 400_000),
        (400_001, 400_000),
        (799_999, 400_000),
        (800_000, 400_000),
        (800_001, 400_001),
        (800_002, 400_001),
        (800_003, 400_002),
    ] {
        assert_eq!(
            member_sort_plan(n).unwrap().scratch,
            MemberScratch::Heap {
                slots: expected,
                bytes: expected * 20
            }
        );
    }
}

#[test]
fn x86_64_layout_overflow_controls_without_allocation() {
    assert_eq!(usize::BITS, 64);
    let max_slots = isize::MAX as usize / 20;
    assert_eq!(
        member_sort_plan(max_slots * 2).unwrap().scratch,
        MemberScratch::Heap {
            slots: max_slots,
            bytes: max_slots * 20
        }
    );
    for n in [max_slots * 2 + 1, usize::MAX / 10 * 2 + 1, usize::MAX] {
        assert_eq!(member_sort_plan(n), Err(MemberCapacityOverflow));
    }
}

#[test]
fn widened_oracle_and_wrong_policy_controls() {
    // u128 formula independently avoids both machine-width failure modes.
    let mut state = 0x0392_6115_u64;
    for i in 0..50_000 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let n = if i < 10_000 { i } else { state as usize };
        let wide = (n as u128).min(400_000).max((n as u128).div_ceil(2));
        let expected = if wide < 205 {
            Ok(MemberScratch::Stack { slots: 204 })
        } else if wide * 20 > i64::MAX as u128 {
            Err(MemberCapacityOverflow)
        } else {
            Ok(MemberScratch::Heap {
                slots: wide as usize,
                bytes: (wide * 20) as usize,
            })
        };
        assert_eq!(member_sort_plan(n).map(|p| p.scratch), expected);
    }
    // Distinguish floor-half, an unconditional cap, and off-by-one stack size.
    assert_ne!(
        member_sort_plan(800_001).unwrap().scratch,
        MemberScratch::Heap {
            slots: 400_000,
            bytes: 8_000_000
        }
    );
    assert_ne!(
        member_sort_plan(205).unwrap().scratch,
        MemberScratch::Stack { slots: 204 }
    );
}
