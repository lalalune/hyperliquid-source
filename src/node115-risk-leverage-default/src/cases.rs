use super::*;
use Leverage::*;

fn tier(maximum: u8) -> Tier {
    Tier {
        opaque: [0; 3],
        maximum,
    }
}

fn meta() -> Meta {
    let universe = [
        (49, Mode::Normal),
        (50, Mode::NoCross),
        (51, Mode::StrictIsolated),
    ]
    .map(|(table, mode)| Info {
        opaque: [0; 3],
        table,
        mode,
    })
    .into();
    let mut builtins: Vec<_> = (0..50).map(|_| Ordered::Small(VecDeque::new())).collect();
    let mut levels = VecDeque::with_capacity(2);
    levels.push_back((0, tier(1)));
    levels.push_back((1, tier(19)));
    levels.pop_front();
    levels.push_back((2, tier(2)));
    assert!(!levels.as_slices().1.is_empty());
    builtins[49] = Ordered::Small(levels);
    let table = |tiers| Table {
        name: String::new(),
        tiers,
        deduction: 0,
    };
    let tree = Ordered::Large(
        (0..32)
            .map(|k| (k, tier(if k == 0 { 21 } else { 5 })))
            .collect(),
    );
    let empty = Ordered::Small(VecDeque::new());
    let tables = Ordered::Small([(50, table(tree)), (51, table(empty))].into());
    Meta {
        universe,
        opaque: [0; 3],
        tables,
        pdi: 1,
        deduction: 0,
        builtins,
    }
}

fn entry(leverage: Leverage) -> Entry {
    Entry {
        leverage,
        a: 0,
        opaque: [1; 3],
        b: 0,
        tail: 1,
    }
}

#[test]
fn first_tier_and_cap() {
    let mut m = meta();
    assert_eq!(default_leverage(10_000, &m), Cross(19));
    assert_eq!(default_leverage(10_001, &m), Isolated(20, 0));
    assert_eq!(default_leverage(10_002, &m), Isolated(3, 0));
    for (limit, expected) in [(0, 0), (20, 20), (255, 20)] {
        m.builtins[49] = Ordered::Small([(0, tier(limit))].into());
        assert_eq!(default_leverage(10_000, &m), Cross(expected));
    }
    m.builtins[49] = Ordered::Large(Default::default());
    assert_eq!(default_leverage(10_000, &m), Cross(3));
}

#[test]
fn guards_precede_lookup() {
    let m = meta();
    for key in [0, 10_003] {
        let mut e = entry(Cross(19));
        e.a = 1 << 63;
        assert!(!e.is_default([0; 20], key, &m));
        e.a = 0;
        e.b = 1;
        assert!(!e.is_default([0; 20], key, &m));
        e.b = 0;
        assert!(std::panic::catch_unwind(|| e.is_default([0; 20], key, &m)).is_err());
    }
}

#[test]
fn wrapped_retention() {
    let m = meta();
    let mut q = VecDeque::with_capacity(8);
    for _ in 0..5 {
        q.push_back((0, entry(Cross(0))));
    }
    q.push_back((10_000, entry(Cross(18))));
    q.push_back((10_000, entry(Cross(19))));
    for _ in 0..5 {
        q.pop_front();
    }
    q.extend([
        (10_001, entry(Isolated(20, -1))),
        (10_001, entry(Isolated(20, 0))),
        (10_002, entry(Cross(3))),
        (10_002, entry(Isolated(3, 0))),
    ]);
    assert!(!q.as_slices().1.is_empty());
    prune(&mut q, &[9; 20], &m);
    assert_eq!(
        q.into_iter()
            .map(|(k, t)| (k, t.leverage))
            .collect::<Vec<_>>(),
        [
            (10_000, Cross(18)),
            (10_001, Isolated(20, -1)),
            (10_002, Cross(3))
        ]
    );
}
