mod reference {
    #![allow(dead_code)]
    include!("../leaf-occupancy/differential.rs");
    pub fn run() {
        let mut cases = 0;
        let mut next = 0;
        for n in 64..924u64 {
            let rows: Vec<_> = (1..=n).map(|i| (4 * i, [i as u8; 32])).collect();
            let initial = HistoryMapRepr::VecDeque {
                cap: n + 3,
                head: n - 1,
                entries: rows.clone(),
            };
            let bulk: Map = rows.iter().map(|&(k, v)| (Key(k), v)).collect();
            let first = if n <= 155 { 0 } else { n - 61 };
            for gap in (first..=n).chain((first > 0).then_some(0)) {
                let mut model = initial.clone();
                let mut counts = vec![];
                let mut native = bulk.clone();
                for key in [4 * gap + 2, 4 * n + 6] {
                    let old = native.insert(Key(key), [234; 32]);
                    let cutoff = *native.keys().rev().nth(49).unwrap();
                    native = native.split_off(&cutoff);
                    assert_eq!(
                        model.publish_history_row(key, [234; 32], &mut counts),
                        Some((old, Some(cutoff.0)))
                    );
                    assert_eq!(model, descriptor(&native), "n={n} gap={gap}");
                    assert_eq!(counts, leaves(&native), "n={n} gap={gap} key={key}");
                    if key == 4 * n + 6 {
                        next += 1;
                    } else {
                        cases += 1;
                    }
                }
            }
            let mut model = initial;
            let mut counts = vec![];
            assert_eq!(
                model.publish_history_row(4 * n, [255; 32], &mut counts),
                Some((Some([n as u8; 32]), Some(4 * (n - 49))))
            );
            assert!(counts.is_empty());
            assert!(matches!(
                model,
                HistoryMapRepr::VecDeque {
                    cap: 50,
                    head: 0,
                    ..
                }
            ));
        }
        for (n, cap, head, dup, mut counts) in [
            (924, 924, 0, false, vec![]),
            (64, 63, 0, false, vec![]),
            (64, 64, 64, false, vec![]),
            (64, 64, 0, true, vec![]),
            (64, 64, 0, false, vec![5]),
        ] {
            let mut model = HistoryMapRepr::VecDeque {
                cap,
                head,
                entries: (0..n).map(|i| (if dup { 0 } else { i }, [0; 32])).collect(),
            };
            let before = (model.clone(), counts.clone());
            assert_eq!(
                model.publish_history_row(u64::MAX, [1; 32], &mut counts),
                None
            );
            assert_eq!((model, counts), before);
        }
        println!("promoted={cases} followup={next} replacements=860 declines=5");
    }
}
fn main() {
    reference::run();
}
