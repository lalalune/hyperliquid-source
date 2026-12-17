use action_wire::delay::{
    batch_modify_alo_only, classify, orders_alo_only, ModifyWire, OrderWire, Payload,
};
use action_wire::variants::ACTION_VARIANTS;

fn valid() -> OrderWire {
    let mut row = OrderWire([0xff; 56]);
    row.0[9] = 2;
    row.0[0] = 0;
    row
}

#[test]
fn all_delay_tables_match_their_linked_destinations() {
    let mut seen = [false; 92];
    let order = valid();
    let modify = ModifyWire {
        prefix: [0xff; 24],
        order,
    };
    let child = classify(0x94, Payload::Order(&[order])).unwrap();
    for line in include_str!(
        "../../../research/work-items/RE-010-node115-action-delay-bindings/dispatch.tsv"
    )
    .lines()
    .skip(1)
    {
        let row: Vec<_> = line.split('\t').collect();
        let index = row[0].parse::<usize>().unwrap();
        assert!(!seen[index]);
        seen[index] = true;
        let payload = match row[3] {
            "false" => Payload::None,
            "order" => Payload::Order(std::slice::from_ref(&order)),
            "modify" => Payload::Modify(&modify),
            "batch" => Payload::BatchModify(std::slice::from_ref(&modify)),
            "inner" => Payload::MultiSig(child),
            _ => panic!("unknown table entry"),
        };
        let got = classify(ACTION_VARIANTS[index].canonical_tag, payload).unwrap();
        assert_eq!(
            got.priority,
            if row[1] == "inner" {
                child.priority
            } else {
                row[1].parse().unwrap()
            }
        );
        assert_eq!(got.is_not_exempt, row[2] == "1");
        assert_eq!(got.is_alo_only, row[3] != "false");
    }
    assert!(seen.into_iter().all(|x| x));
    assert_eq!(classify(0, Payload::None), classify(0x9a, Payload::None));
    assert_eq!(classify(0x85, Payload::None), classify(0x9a, Payload::None));
    assert_eq!(classify(0xe2, Payload::None), None);
    assert_eq!(classify(0x94, Payload::None), None);
    assert_eq!(classify(0x86, Payload::Modify(&modify)), None);
    let user = classify(0x87, Payload::None).unwrap();
    assert!(!user.is_not_exempt);
    let wrapped = classify(0xba, Payload::MultiSig(user)).unwrap();
    assert!(wrapped.is_not_exempt && !wrapped.is_alo_only);
    assert_eq!(classify(0xba, Payload::MultiSig(wrapped)), Some(wrapped));
}

#[test]
fn order_stride_and_iterator_advance() {
    assert_eq!(std::mem::size_of::<OrderWire>(), 56);
    assert_eq!(std::mem::size_of::<ModifyWire>(), 80);
    assert!(!orders_alo_only(&mut [].iter()));
    let rows = [valid(); 4];
    let mut it = rows.iter();
    assert!(orders_alo_only(&mut it));
    assert_eq!(it.len(), 0);
    for (byte, value) in [(9, 0), (9, 1), (9, 3), (9, 255), (0, 1), (0, 255)] {
        for i in 0..rows.len() {
            let mut bad = rows;
            bad[i].0[byte] = value;
            let mut it = bad.iter();
            assert!(!orders_alo_only(&mut it));
            assert_eq!(it.len(), rows.len() - i - 1);
        }
    }
}

#[test]
fn only_the_batch_modify_arm_has_the_ten_thousand_limit() {
    assert!(!batch_modify_alo_only(&[]));
    let mut rows = vec![
        ModifyWire {
            prefix: [0x34; 24],
            order: valid()
        };
        10_001
    ];
    assert!(batch_modify_alo_only(&rows[..10_000]));
    assert!(!batch_modify_alo_only(&rows));
    rows[9999].order.0[9] = 3;
    assert!(!batch_modify_alo_only(&rows[..10_000]));
    assert!(orders_alo_only(&mut vec![valid(); 10_001].iter()));
}

#[test]
fn delay_seconds_from_native_dispatch_and_priority_helpers() {
    use action_wire::delay::{DelayConfig, Timing};
    let mut seen = [[false; 92]; 2];
    let mut count = 0;
    for line in
        include_str!("../../../research/work-items/RE-010-node115-action-delay-seconds/seconds.tsv")
            .lines()
            .skip(1)
    {
        let c: Vec<_> = line.split('\t').collect();
        let idx: usize = c[0].parse().unwrap();
        let depth: usize = c[1].parse().unwrap();
        let flag = c[2] == "1";
        let config = DelayConfig {
            cap_priority: c[5] == "1",
            minimum_delay: c[6].parse().unwrap(),
            default_delay: c[7].parse().unwrap(),
            maximum_priority: c[8].parse().unwrap(),
        };
        let rows: Vec<OrderWire> = match c[9] {
            "-" => vec![],
            s if s.starts_with("alo*") => vec![valid(); s[4..].parse().unwrap()],
            s => s
                .split(';')
                .map(|item| {
                    let mut row = OrderWire([0; 56]);
                    let mut values = item.split(',');
                    row.0[9] = values.next().unwrap().parse().unwrap();
                    row.0[0] = values.next().unwrap().parse().unwrap();
                    let asset: u32 = values.next().unwrap().parse().unwrap();
                    row.0[32..36].copy_from_slice(&asset.to_le_bytes());
                    row
                })
                .collect(),
        };
        let modifies: Vec<_> = rows
            .iter()
            .map(|&order| ModifyWire {
                prefix: [0; 24],
                order,
            })
            .collect();
        let (input, payload) = match idx {
            2 => (
                Timing::BatchModify {
                    rows: &modifies,
                    use_default: flag,
                },
                Payload::BatchModify(&modifies),
            ),
            3 | 4 => (Timing::Cancel { immediate: flag }, Payload::None),
            12 => (
                Timing::Modify {
                    row: &modifies[0],
                    use_default: flag,
                },
                Payload::Modify(&modifies[0]),
            ),
            14 => (
                Timing::Order {
                    rows: &rows,
                    grouping: c[3].parse().unwrap(),
                    priority: c[4].parse().unwrap(),
                },
                Payload::Order(&rows),
            ),
            _ => (Timing::Plain, Payload::None),
        };
        let tag = ACTION_VARIANTS[idx].canonical_tag;
        let mut result = config.seconds(tag, input).unwrap();
        let mut flags = classify(tag, payload).unwrap();
        seen[depth.min(1)][idx] = true;
        assert!(depth <= seen.len());
        for layer in seen.iter_mut().take(depth) {
            layer[52] = true;
            result = config.seconds(0xba, Timing::MultiSig(result)).unwrap();
            flags = classify(0xba, Payload::MultiSig(flags)).unwrap();
        }
        assert_eq!(flags.is_cancel, c[10] == "1", "{line}");
        assert_eq!(
            result.map_or_else(|e| e as u16, |_| 0x1a2),
            c[11].parse::<u16>().unwrap(),
            "{line}"
        );
        if let Ok(value) = result {
            assert_eq!(
                value.to_bits(),
                u64::from_str_radix(c[12], 16).unwrap(),
                "{line}"
            );
        }
        count += 1;
    }
    assert_eq!(seen, [[true; 92]; 2]);
    assert_eq!(count, 331);
}

#[test]
fn timing_rejects_wrong_payloads_and_preserves_inner_errors() {
    use action_wire::delay::{DelayConfig, DelayError, Timing};
    let config = DelayConfig {
        cap_priority: false,
        minimum_delay: 0.125,
        default_delay: 0.5,
        maximum_priority: 1.0,
    };
    for tag in [0x88, 0x89, 0x8a, 0x92, 0x94, 0xba, 0xe2] {
        assert_eq!(config.seconds(tag, Timing::Plain), None);
    }
    assert_eq!(
        config.seconds(0x86, Timing::Cancel { immediate: true }),
        None
    );
    assert_eq!(config.seconds(0x85, Timing::Plain), Some(Ok(0.5)));
    assert_eq!(
        config.seconds(0xba, Timing::MultiSig(Err(DelayError::InvalidAsset))),
        Some(Err(DelayError::InvalidAsset))
    );
}

#[test]
fn caller_floors_success_only_then_scales_both_paths() {
    use action_wire::delay::{DelayConfig, DelayError::*};
    let mut count = 0;
    for line in
        include_str!("../../../research/work-items/RE-010-node115-action-delay-seconds/caller.tsv")
            .lines()
            .skip(1)
    {
        let c: Vec<_> = line.split('\t').collect();
        let result = match c[0].parse::<u16>().unwrap() {
            0x1a2 => Ok(c[1].parse().unwrap()),
            0xb6 => Err(InvalidPriority),
            0xb7 => Err(InvalidOrderType),
            0xb9 => Err(InvalidAsset),
            0xba => Err(MixedOrderTypes),
            0x158 => Err(TooManyModifications),
            _ => panic!("unexpected delay tag"),
        };
        let config = DelayConfig {
            cap_priority: false,
            minimum_delay: 0.,
            default_delay: c[2].parse().unwrap(),
            maximum_priority: 1.,
        };
        let seconds = config.scaled_seconds(result, c[3] == "1", c[4].parse().unwrap());
        assert_eq!(
            seconds.to_bits(),
            u64::from_str_radix(c[5], 16).unwrap(),
            "{line}"
        );
        count += 1;
    }
    assert_eq!(count, 36);
}
