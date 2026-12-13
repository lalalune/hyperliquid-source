// Probe the checked fast path and saturating fallback separately.
fn combine(a: u64, b: u64) -> u64 {
    let (sum, overflow) = a.overflowing_add(b);
    if overflow {
        a.saturating_add(b)
    } else {
        sum
    }
}

#[test]
fn reference_oracle_boundaries() {
    for (a, b, expected) in [
        (47, 62, 6),
        (0, 0, 1),
        (1, 1, 1),
        (19, 0, 1),
        (19, 1, 2),
        (0, 45, 3),
        (u64::MAX, 2, 922337203685477581),
    ] {
        let input = Action::A9e(ReferenceOracle([0; 3], a, [0; 3], b));
        assert_eq!(weight(&input).get(), expected);
        assert_eq!(combine(a, b), a.saturating_add(b));
    }
}

#[inline(never)]
pub fn multi(w: &WrapperAct) -> Weight {
    let a = weight(&w.inner);
    let b = count(w.count as u64);
    let (product, overflow) = a.get().overflowing_mul(b.get());
    (!overflow)
        .then_some(product)
        .and_then(Weight::new)
        .unwrap_or_else(|| a.saturating_mul(b))
}

#[test]
fn wrapper_boundaries() {
    for (count, len, expected) in [
        (47, 62, 2914),
        (0, 0, 1),
        (1, 1, 1),
        (19, 0, 19),
        (19, 1, 19),
        (0, 45, 45),
        (usize::MAX, 2, u64::MAX),
    ] {
        let input = Action::Aba(WrapperAct {
            pad: [0; 2],
            count,
            inner: Box::new(Action::A88(Count(vec![0; len]))),
        });
        assert_eq!(weight(&input).get(), expected);
    }
}
