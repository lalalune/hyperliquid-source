// Exercise the Rust partition with synthetic predicate classes only.
unsafe fn ext_bool(k: &Kind) -> bool {
    k.tag & 1 != 0
}
unsafe fn ext_alo(k: &Kind) -> bool {
    k.tag & 2 != 0
}

#[test]
fn order() {
    for n in [0, 1, 4, 5, 16, 33, 129] {
        let input = [0, 3, 2, 0x86, 1, 0x86, 2, 0];
        let actions: Vec<_> = input
            .iter()
            .cycle()
            .take(n)
            .map(|&tag| Action {
                head: [0; 2],
                kind: Kind {
                    tag,
                    rest: [0; 0x53],
                },
                x: [0; 5],
                flag: false,
                y: [0; 2],
            })
            .collect();
        let rows = actions
            .iter()
            .enumerate()
            .map(|(index, action)| Checked {
                action,
                status: Indexed {
                    index,
                    check: Err(Status::Nested {
                        detail: vec![Status::Rejected],
                    }),
                },
            })
            .collect();
        let result: Vec<_> = by_priority(rows)
            .into_iter()
            .map(|x| x.status.index)
            .collect();
        let mut expected: Vec<_> = (0..n).collect();
        expected.sort_by_key(|i| [3, 2, 1, 0, 2, 0, 1, 3][i % 8]);
        assert_eq!(result, expected);
    }
}
