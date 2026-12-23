// MIT. Included by the action 31 harness only for the Rust test binary.
use super::*;
use boundary::Row;

fn result_tag(result: ActionResultWrap, master: User, child: [u8; 20]) -> u16 {
    use ActionError::*;
    match result {
        ActionResultWrap::OkUnit => 0x1a2,
        ActionResultWrap::Err(e) => match e {
            DuplicateLabel => 0xe6,
            InvalidLabel => 0xe8,
            TooLong => 0x158,
            NoChild(sender, key) => {
                assert_eq!((sender, key), (master.0, child));
                0xeb
            }
            _ => panic!("unexpected rejection"),
        },
        _ => panic!("unexpected outer tag"),
    }
}

#[test]
fn projection() {
    use std::mem::{offset_of, size_of};
    assert_eq!(offset_of!(Exchange, rows), 0x3c58);
    assert_eq!(offset_of!(Exchange, alias_table), 0x3ca0);
    assert_eq!(size_of::<boundary::Rows>(), 72);
    assert_eq!(offset_of!(Sub, child), 24);
    assert_eq!(offset_of!(Row, child), 24);
    assert_eq!(size_of::<Row>(), 64);
    assert_eq!(size_of::<Result<(), ActionError>>(), 112);
    assert_eq!(size_of::<ActionResultWrap>(), 128);
}

#[test]
fn caller_with_interpreted_cases() {
    // The TSV projects "other" as a missing master. Restore its distinct key
    // and rows using the original fixture constructor in rename-ownership.
    let sender = User(std::array::from_fn(|i| i as u8));
    let child = std::array::from_fn(|i| 40 + i as u8);
    let mut cases = 0;
    for line in include_str!("rename_115.tsv").lines() {
        let [case, keys, text, tag, changed]: [&str; 5] =
            line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let mut ex = fresh();
        let mut master = sender.0;
        let children: Vec<[u8; 20]> = if case.starts_with("other-") {
            master[19] = 255;
            vec![[71; 20], [72; 20], child]
        } else if keys.is_empty() || keys == "-" {
            Vec::new()
        } else {
            keys.split(',')
                .map(|key| {
                    assert_eq!(key.len(), 40);
                    std::array::from_fn(|i| u8::from_str_radix(&key[2 * i..2 * i + 2], 16).unwrap())
                })
                .collect()
        };
        if !case.starts_with("missing-") {
            let rows = children
                .into_iter()
                .zip(["Alpha", "bETA", "six"])
                .map(|(child, name)| Row {
                    name: name.into(),
                    child,
                    master,
                })
                .collect();
            ex.rows.insert(master, rows);
        }
        let mut expected = ex.rows.clone();
        let changed: isize = changed.parse().unwrap();
        let action = Sub {
            name: (text != "-").then(|| {
                let mut s = String::with_capacity(text.len() + 29);
                s.push_str(text);
                s
            }),
            child,
        };
        let input = action.name.as_ref().map(|s| (s.as_ptr(), s.capacity()));
        let got = result_tag(e2b_sub(&mut ex, &sender, &action), sender, child);
        assert_eq!(got, u16::from_str_radix(tag, 16).unwrap(), "{case}");
        if let Ok(i) = usize::try_from(changed) {
            expected[&master][i].name = text.to_owned();
            let stored = &ex.rows[&master][i].name;
            assert_ne!(stored.as_ptr(), input.unwrap().0, "{case}");
            assert_eq!(stored.capacity(), text.len(), "{case}");
        }
        assert_eq!(ex.rows, expected, "{case}");
        assert_eq!(
            action.name.as_ref().map(|s| (s.as_ptr(), s.capacity())),
            input
        );
        assert_eq!(action.name.as_deref(), (text != "-").then_some(text));
        cases += 1;
    }
    assert_eq!(cases, 74);
}

#[test]
fn distinct_sender_and_effective_user() {
    let mut ex = fresh();
    let sender = User([7; 20]);
    let child = [9; 20];
    let effective = User(child);
    ex.alias_table.insert(sender, effective);
    for (master, key, label) in [(sender.0, child, "old"), (effective.0, [8; 20], "new")] {
        ex.rows.insert(
            master,
            vec![Row {
                master,
                child: key,
                name: label.into(),
            }],
        );
    }
    let before = ex.rows.clone();
    let act = Sub {
        child,
        name: Some("new".into()),
    };
    ex.prior_keys.insert(effective);
    assert!(matches!(
        e2b_sub(&mut ex, &sender, &act),
        ActionResultWrap::Err(ActionError::PriorKey)
    ));
    assert_eq!(ex.rows, before);
    ex.prior_keys.clear();
    assert_eq!(
        result_tag(e2b_sub(&mut ex, &sender, &act), sender, child),
        0x1a2
    );
    assert_eq!(ex.rows[&sender.0][0].name, "new");
    assert_eq!(ex.rows[&effective.0], before[&effective.0]);
    assert_eq!(
        result_tag(e2b_sub(&mut ex, &sender, &act), sender, child),
        0xe6
    );
}
