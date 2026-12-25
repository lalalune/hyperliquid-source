// SPDX-License-Identifier: MIT
#[test]
fn tier_vector_reuse() {
    type Pair = (u64, Row);
    assert_eq!((size_of::<Pair>(), align_of::<Pair>()), (40, 8));
    for cap in [8usize, 9, 129, 130, 261] {
        for left in [0, 1, cap / 2 - 1, cap / 2, cap / 2 + 1, cap - 1] {
            for advance in [0, 1] {
                let mut input = Vec::<Pair>::with_capacity(cap);
                let base = input.as_ptr();
                for i in 0..left + advance {
                    input.push((i as u64, Row {
                        leverage: NonZeroU8::MIN, upper: None, deduction: !(i as u64),
                    }));
                }
                let mut it = input.into_iter();
                if advance == 1 {
                    it.next().unwrap();
                }
                let out: Vec<_> = it.collect();
                let reuse = advance == 0 || left >= cap / 2;
                let expected = if reuse { cap } else if left == 0 { 0 } else { left.max(4) };
                assert_eq!(out.capacity(), expected);
                assert_eq!(out.as_ptr() == base, reuse);
                assert_eq!(out.len(), left);
                for (i, (key, row)) in out.iter().enumerate() {
                    assert_eq!(*key, (advance + i) as u64);
                    assert_eq!(row.deduction, !*key);
                }
                println!("cap={cap} advance={advance} left={left} reused={reuse} capacity={expected}");
            }
        }
    }
}
