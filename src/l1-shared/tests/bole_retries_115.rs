//! Compare canonical amount requests to the interpreted retry loop at 0x2bb52a0.
use l1_shared::state_guards::try_bole_amount;
use std::cell::Cell;

#[test]
fn quantities_calls_and_last_result_match_node_115() {
    let data =
        include_str!("../../../research/work-items/RE-001-i3914-bole-retries-115/vectors.tsv");
    assert_eq!(data.lines().skip(1).count(), 75);
    for row in data.lines().skip(1) {
        let fields: Vec<_> = row.split('\t').collect();
        let request = (fields[0] != "-").then(|| fields[0].parse::<u64>().unwrap());
        let mut bases = fields[1].split(',').map(|s| s.parse::<i128>().unwrap());
        let tags: Vec<_> = fields[2]
            .split(',')
            .map(|s| s.parse::<u8>().unwrap())
            .collect();
        let lookups = Cell::new(0usize);
        let mut quantities = Vec::new();
        let outcome = try_bole_amount(
            request,
            || {
                lookups.set(lookups.get() + 1);
                let value = bases.next().unwrap();
                u64::try_from(value).map_err(|_| u8::try_from(-value).unwrap())
            },
            |amount| {
                quantities.push(amount.to_string());
                let index = lookups.get().saturating_sub(1);
                let marker = 21 + index as u8;
                match tags[index] {
                    3 => Err(marker),
                    tag => Ok((tag, marker)),
                }
            },
            |_| true,
        );
        let (tag, marker) = outcome.unwrap_or_else(|code| (3, code));
        assert_eq!(lookups.get().to_string(), fields[3], "{row}");
        assert_eq!(
            quantities.join(","),
            fields[4].trim_start_matches('-'),
            "{row}"
        );
        assert_eq!(tag.to_string(), fields[5], "{row}");
        assert_eq!(marker.to_string(), fields[6], "{row}");
    }
}

#[test]
fn explicit_amount_and_no_change_do_not_retry() {
    assert_eq!(
        try_bole_amount(
            Some(u64::MAX),
            || panic!("unexpected lookup"),
            Err::<(), _>,
            |_| true
        ),
        Err(u64::MAX),
    );
    let mut calls = 0;
    let result = try_bole_amount(
        None,
        || Ok::<_, u8>(0),
        |_| {
            calls += 1;
            Ok(None::<u64>)
        },
        |_| true,
    );
    assert_eq!((result, calls), (Ok(None), 1));
}

#[test]
fn terminal_fault_during_a_retry_stops_before_the_third_lookup() {
    let mut bases = [Ok(10), Err("fault")].into_iter();
    let result = try_bole_amount(
        None,
        || bases.next().expect("extra lookup"),
        |_| Err::<(), _>("refused"),
        |&error| error == "refused",
    );
    assert_eq!(result, Err("fault"));
}
