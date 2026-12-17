mod tree;
use tree::{insert, Order, Orders};

fn payload(n: u8) -> Order {
    Order([n; 34], n % 2 == 0, [!n; 69])
}

fn check(v: &Order, n: u8) {
    assert_eq!(v.0, [n; 34]);
    assert_eq!(v.1, n % 2 == 0);
    assert_eq!(v.2, [!n; 69]);
}

#[test]
fn transition_matrix() {
    assert_eq!(std::mem::size_of::<Option<Order>>(), 104);
    assert_eq!(std::mem::offset_of!(Order, 1), 34);
    let mut count = 0;
    for n in [0, 1, 30, 31, 32, 33, 63, 64, 65] {
        for tree in [false, true] {
            for head in [0, 1, 47, 79] {
                if tree && head != 0 {
                    continue;
                }
                for key in (0..=2 * n).chain([u64::MAX]) {
                    let mut expected: Vec<_> = (0..n).map(|i| (2 * i + 1, i as u8)).collect();
                    let pairs = expected.iter().map(|&(k, v)| (k, payload(v)));
                    let mut m = if tree {
                        Orders::Large(pairs.collect())
                    } else {
                        let mut q = std::collections::VecDeque::with_capacity(80);
                        q.push_back((0, payload(0)));
                        for _ in 0..head {
                            q.push_back((0, payload(0)));
                            q.pop_front();
                        }
                        q.extend(pairs);
                        q.pop_front();
                        Orders::Small(q)
                    };
                    let old = insert(&mut m, key, payload(245));
                    let found = expected.iter().position(|x| x.0 == key);
                    if let Some(i) = found {
                        check(&old.unwrap(), expected[i].1);
                        expected[i].1 = 245;
                    } else {
                        assert!(old.is_none());
                        expected.push((key, 245));
                        expected.sort_unstable();
                    }
                    let large = if tree {
                        n >= 32
                    } else {
                        n >= 64 && found.is_none()
                    };
                    assert_eq!(
                        matches!(m, Orders::Large(_)),
                        large,
                        "n={n} tree={tree} key={key}"
                    );
                    let actual: Vec<_> = match &m {
                        Orders::Small(q) => q.iter().map(|(k, v)| (*k, v)).collect(),
                        Orders::Large(t) => t.iter().map(|(k, v)| (*k, v)).collect(),
                    };
                    assert_eq!(actual.len(), expected.len());
                    for ((k, v), (want, id)) in actual.into_iter().zip(expected) {
                        assert_eq!(k, want);
                        check(v, id);
                    }
                    count += 1;
                }
            }
        }
    }
    println!("{count} cases");
}
