use node115_limb_add_family::{add_with_carry, guarded_add, Addition, CountOutsideStorage, Guarded};

#[test]
fn add_with_carry_full_carry_chain_and_commutativity() {
    let mut left = [u64::MAX; 4];
    let out = add_with_carry(&mut left, [1, 0, 0, 0]);
    assert_eq!(out, Addition { words: [0; 4], carry: 1 });
    assert_eq!(left, [0; 4]);

    let mut max_plus_max = [u64::MAX; 4];
    let out2 = add_with_carry(&mut max_plus_max, [u64::MAX; 4]);
    assert_eq!(
        out2,
        Addition {
            words: [u64::MAX - 1, u64::MAX, u64::MAX, u64::MAX],
            carry: 1,
        }
    );

    let a = [u64::MAX, 0, u64::MAX, 0x7fff_ffff_ffff_ffff];
    let b = [1, u64::MAX, 1, 0x8000_0000_0000_0000];
    let mut ab = a;
    let mut ba = b;
    assert_eq!(add_with_carry(&mut ab, b), add_with_carry(&mut ba, a));
    assert_eq!(ab, ba);

    let mut id = a;
    assert_eq!(add_with_carry(&mut id, [0; 4]), Addition { words: a, carry: 0 });
}

#[test]
fn guarded_add_status_boundaries_and_inactive_slot_preservation() {
    let sentinel = [0xdead_beef_cafe_babe; 4];

    let mut empty: [[u64; 4]; 0] = [];
    assert_eq!(guarded_add(&mut empty, 0), Ok(Guarded { count: 0, status: 44 }));
    assert_eq!(guarded_add(&mut empty, 1), Err(CountOutsideStorage));

    let mut buf = [[1, 2, 3, 4], sentinel];
    assert_eq!(guarded_add(&mut buf, 0), Ok(Guarded { count: 0, status: 44 }));
    assert_eq!(guarded_add(&mut buf, 1), Ok(Guarded { count: 1, status: 44 }));
    assert_eq!(buf, [[1, 2, 3, 4], sentinel]);

    let mut wrap = [[u64::MAX; 4], [1, 0, 0, 0], sentinel];
    assert_eq!(guarded_add(&mut wrap, 2), Ok(Guarded { count: 1, status: 0 }));
    assert_eq!(wrap[0], [0; 4]);
    assert_eq!(wrap[1], [1, 0, 0, 0]);
    assert_eq!(wrap[2], sentinel);

    assert_eq!(guarded_add(&mut wrap, usize::MAX), Err(CountOutsideStorage));
    assert_eq!(wrap[2], sentinel);
}

#[test]
fn guarded_add_chained_stack_reduction() {
    let mut stack = [
        [u64::MAX, 0, 0, 0],
        [1, u64::MAX - 1, 0, 0],
        [0, 1, u64::MAX - 1, 0],
        [0, 0, 1, u64::MAX],
    ];
    let mut count = stack.len();
    while count >= 2 {
        let g = guarded_add(&mut stack, count).unwrap();
        assert_eq!(g.status, 0);
        assert_eq!(g.count, count - 1);
        count = g.count;
    }
    assert_eq!(guarded_add(&mut stack, count), Ok(Guarded { count: 1, status: 44 }));
    assert_eq!(stack[0], [0; 4]);
    assert_eq!(stack[1], [1, u64::MAX, u64::MAX, u64::MAX]);
    assert_eq!(stack[2], [0, 1, u64::MAX, u64::MAX]);
    assert_eq!(stack[3], [0, 0, 1, u64::MAX]);
}
