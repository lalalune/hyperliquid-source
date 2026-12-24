// SPDX-License-Identifier: MIT
use super::*;
use keys::StarAction;
use std::collections::{BTreeMap, VecDeque};

const TAGS: [Action; 23] = {
    use Action::*;
    use StarAction as S;
    [
        Star(S::ModifyApproval),
        Star(S::ModifyBackstopLiquidatorApproval),
        Star(S::SetReduceOnly),
        Star(S::Cancel),
        Star(S::CancelAll),
        Star(S::Order),
        Star(S::SendAsset),
        Star(S::SetOracle),
        RegisterAsset,
        SetOracle,
        InsertMarginTable,
        SetFeeRecipient,
        HaltTrading,
        SetMarginTableIds,
        SetOpenInterestCaps,
        SetFundingMultipliers,
        SetMarginModes,
        SetDeployerFees,
        SetFundingInterestRates,
        DisableDex,
        SetPerpAnnotation,
        MigrateDexQuoteToken,
        SetFundingClamps,
    ]
};

fn hip3(table: Table, deployer: User) -> Row {
    let schema = Box::new(Schema {
        prefix: [0x23; 80],
        table,
        deployer,
    });
    Row {
        prefix: [0x34; 0x378],
        kind: Kind::Hip3(Hip3 {
            first: vec![],
            rest: [0x56; 0x110],
            schema,
            suffix: [0x78; 0x68],
        }),
    }
}

fn schema(row: &Row) -> &Schema {
    let Kind::Hip3(h) = &row.kind else { panic!() };
    &h.schema
}

#[test]
fn geometry() {
    use std::mem::offset_of;
    assert_eq!((size_of::<Row>(), offset_of!(Row, kind)), (0x510, 0x378));
    assert_eq!(
        (offset_of!(Schema, table), offset_of!(Schema, deployer)),
        (0x50, 0x70)
    );
    assert_eq!(
        (
            size_of::<Change>(),
            offset_of!(Change, action),
            offset_of!(Change, user)
        ),
        (22, 1, 2)
    );
    assert_eq!(size_of::<(Action, BTreeSet<User>)>(), 32);
    assert_eq!(
        (size_of::<Result<Table, Error>>(), align_of::<Error>()),
        (112, 16)
    );
    let r = hip3(Table::new(), [0; 20]);
    let Kind::Hip3(h) = &r.kind else { panic!() };
    assert_eq!(
        std::ptr::addr_of!(h.schema) as usize - std::ptr::addr_of!(r) as usize,
        0x4a0
    );
    for (i, key) in TAGS.into_iter().enumerate() {
        // All valid variants have a one-byte representation in this pinned build.
        assert_eq!(unsafe { std::mem::transmute::<Action, u8>(key) }, i as u8);
    }
}

fn tag(s: &str) -> Action {
    TAGS[s.parse::<usize>().unwrap()]
}
fn table(text: &str, users: &BTreeMap<&str, User>, ring: &str) -> Table {
    let (capacity, head) = ring
        .split_once('/')
        .map(|(c, h)| (c.parse().unwrap(), h.parse().unwrap()))
        .unwrap_or((0, 0));
    let mut q = VecDeque::with_capacity(capacity);
    for _ in 0..head {
        q.push_back((TAGS[0], BTreeSet::new()))
    }
    for (i, kv) in text
        .split_whitespace()
        .filter(|&s| s != "empty")
        .enumerate()
    {
        let (k, list) = kv.split_once(':').unwrap();
        let set = list[1..list.len() - 1]
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|u| users[u])
            .collect();
        q.push_back((tag(k), set));
        if i == 0 {
            for _ in 0..head {
                q.pop_front();
            }
        }
    }
    if head > 0 {
        assert_eq!(
            (q.capacity(), q.as_slices().0.len()),
            (capacity, capacity - head)
        );
    }
    Table::Small(q)
}

#[test]
fn oracle() {
    let text = include_str!("oracle.tsv");
    let users: BTreeMap<_, User> = text
        .lines()
        .filter_map(|line| {
            let (name, hex) = line.strip_prefix("# user\t")?.split_once('\t')?;
            Some((
                name,
                std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()),
            ))
        })
        .collect();
    let mut count = 0;
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let cols: Vec<_> = line.split('\t').collect();
        let [name, kind, ring, before, items, status, after] = cols[..] else {
            panic!()
        };
        let original = table(before, &users, "-");
        let chosen = if kind == "main" {
            Row {
                prefix: [0; 0x378],
                kind: Kind::Main,
            }
        } else {
            hip3(table(before, &users, ring), users["Z"])
        };
        let mut rows = [
            hip3(original.clone(), users["A"]),
            chosen,
            hip3(original.clone(), users["B"]),
        ];
        let input = items
            .split_whitespace()
            .filter(|&s| s != "-")
            .map(|x| {
                let (k, u) = x[1..].split_once(':').unwrap();
                Change {
                    allow: x.starts_with('+'),
                    action: tag(k),
                    user: users[u],
                }
            })
            .collect();
        let result = apply(&mut rows[1], input);
        let actual = match result {
            Ok(()) => "0x1a2".to_owned(),
            Err(Error::Invalid(msg)) => format!("0xf0:{msg}"),
            Err(Error::Main) => "0xf3".to_owned(),
            _ => panic!(),
        };
        assert_eq!(actual, status, "{name}");
        if kind == "main" {
            assert!(matches!(rows[1].kind, Kind::Main));
        } else {
            let updated = schema(&rows[1]);
            assert_eq!(updated.deployer, users["Z"]);
            assert_eq!(updated.prefix, [0x23; 80]);
            let expected = if after == "unchanged" {
                original.clone()
            } else {
                table(after, &users, "-")
            };
            assert!(
                updated.table == expected,
                "{name} changed table or ordering"
            );
        }
        assert!(schema(&rows[0]).table == original && schema(&rows[2]).table == original);
        println!("{name}\t{actual}\t{after}");
        count += 1;
    }
    assert_eq!(count, 38);
}

#[test]
fn all_actions_and_tree() {
    // Synthetic tree exercises demotion. The 23-key action type cannot naturally promote.
    let all = BTreeMap::from_iter(TAGS.map(|k| (k, BTreeSet::from([[1; 20]]))));
    let mut row = hip3(Table::Large(all.clone()), [0; 20]);
    assert!(
        apply(
            &mut row,
            vec![Change {
                action: TAGS[3],
                user: [0; 20],
                allow: false
            }]
        )
        .is_err()
    );
    assert!(schema(&row).table == Table::Large(all));
    let input = TAGS
        .into_iter()
        .map(|action| Change {
            action,
            user: [1; 20],
            allow: false,
        })
        .collect();
    assert!(apply(&mut row, input).is_ok());
    assert!(schema(&row).table == Table::new());
}
