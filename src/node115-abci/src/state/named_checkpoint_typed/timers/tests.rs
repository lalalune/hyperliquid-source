use super::*;
macro_rules! fixture {
    ($f:literal) => {
        include_bytes!(concat!(
            "../../../../../../research/work-items/RE-009-node115-abci-timers-checkpoint/",
            $f
        ))
    };
}

fn read<T: Value>(bytes: &[u8]) -> Result<T, GuardError> {
    let mut c = Cursor { bytes, at: 0 };
    let value = T::read(&mut c, None)?;
    if c.at != bytes.len() {
        return Err(GuardError::Desync(bytes.len() - c.at));
    }
    Ok(value)
}

fn encode<T: Encode>(value: &T) -> Result<Vec<u8>, ()> {
    let mut result = Vec::new();
    value.encode(&mut Writer(&mut result))?;
    Ok(result)
}

fn replay<T: Value + Encode + Eq + std::fmt::Debug>(bytes: &[u8]) -> T {
    let value = read::<T>(bytes).unwrap();
    assert_eq!(encode(&value).unwrap(), bytes);
    assert_eq!(read::<T>(&encode(&value).unwrap()).unwrap(), value);
    value
}

#[test]
fn typed_timer_values_match_both_named_writers() {
    let mut delay = replay::<ActionDelayer>(fixture!("populated-41.rmp"));
    assert_eq!(delay.n_total_delayed_actions, 2);
    assert_eq!(delay.delay_scale.0, (-0.0f64).to_bits());
    let rows = &delay.delayed_actions.0;
    assert_eq!(rows.len(), 2);
    assert!(rows[0].1.is_empty());
    assert_eq!(rows[1].1[0].action.tag(), "cancel");
    assert_eq!(rows[1].1[1].action.tag(), "scheduleCancel");
    delay.n_total_delayed_actions = 128;
    let changed = encode(&delay).unwrap();
    assert_ne!(changed, fixture!("populated-41.rmp"));
    assert_eq!(read::<ActionDelayer>(&changed).unwrap(), delay);
    let alternate = replay::<ActionDelayer>(fixture!("alternate-41.rmp"));
    assert_eq!(alternate.delayed_actions.0[0].1[0].action.tag(), "noop");
    let mut pt = replay::<PriorityTracker>(fixture!("populated-53.rmp"));
    assert_eq!(pt.pgp.0[0].0, User([4; 20]));
    assert_eq!(pt.pgp.0[1].0, User([3; 20]));
    assert_eq!(pt.pgp.0[0].1.upper_c, SignedAmount(i64::MIN));
    assert_eq!(pt.pgp.0[0].1.upper_p, SignedAmount(i64::MAX));
    let rows = pt.gpa.as_ref().unwrap();
    assert_eq!(rows[0].cw, Some(NodeIp([192, 0, 2, 255])));
    assert_eq!(rows[1].pw, Some(NodeIp([127, 128, 1, 0])));
    pt.gpc.gm = 127;
    let changed = encode(&pt).unwrap();
    assert_ne!(changed, fixture!("populated-53.rmp"));
    assert_eq!(read::<PriorityTracker>(&changed).unwrap(), pt);
    let other = replay::<PriorityTracker>(fixture!("alternate-53.rmp"));
    assert!(other.gpa.is_none());
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&s[at..at + 2], 16).unwrap())
        .collect()
}

fn canonical<T: Value + Encode>(bytes: &[u8]) -> bool {
    read::<T>(bytes).is_ok_and(|value| encode(&value).as_deref() == Ok(bytes))
}

fn accepts(slot: &str, bytes: &[u8]) -> bool {
    match slot {
        "41" => canonical::<ActionDelayer>(bytes),
        "53" => canonical::<PriorityTracker>(bytes),
        _ => panic!("unknown slot {slot}"),
    }
}

#[test]
fn all_resident_action_tags_replay_from_the_two_writers() {
    use std::collections::BTreeMap;
    let mut cases = BTreeMap::new();
    let mut schedule = replay::<ActionDelayer>(fixture!("alternate-41.rmp"));
    let mut count = 0;
    for line in std::str::from_utf8(fixture!("actions.tsv"))
        .unwrap()
        .lines()
        .skip(1)
    {
        let row = line.split('\t').collect::<Vec<_>>();
        let index = row[1].parse::<usize>().unwrap();
        assert_eq!(*cases.entry(index).or_insert(row[0]), row[0]);
        let expected = unhex(row[4]);
        let act = read::<action::Action>(&expected)
            .unwrap_or_else(|e| panic!("{} {count} {e:?}", row[0]));
        assert_eq!(act.tag(), row[0]);
        assert_eq!(encode(&act).unwrap(), expected, "case {count}");
        schedule.delayed_actions.0[0].1[0].action = act;
        assert_eq!(
            replay::<ActionDelayer>(&encode(&schedule).unwrap()),
            schedule
        );
        count += 1;
    }
    assert_eq!(count, 180);
    assert!(cases.keys().copied().eq(0..92));
}

#[test]
fn refusals_normalizations_and_local_limits() {
    for line in std::str::from_utf8(fixture!("replay.tsv"))
        .unwrap()
        .lines()
        .skip(1)
    {
        let row = line.split('\t').collect::<Vec<_>>();
        let slot = row[2];
        let bytes = unhex(row[5]);
        assert!(accepts(slot, &bytes));
        assert!(!accepts(slot, &unhex(row[4])));
        assert!(!accepts(slot, &unhex(row[6])));
        for end in 0..bytes.len() {
            assert!(!accepts(slot, &bytes[..end]), "slot {slot} cut at {end}");
        }
        let mut trailing = bytes;
        trailing.push(0xc0);
        assert!(!accepts(slot, &trailing));
    }

    for line in std::str::from_utf8(fixture!("controls.tsv"))
        .unwrap()
        .lines()
        .skip(1)
    {
        let row = line.split('\t').collect::<Vec<_>>();
        let (name, slot) = (row[1], row[2]);
        match row[0] {
            "rejected" => {
                assert_eq!(row[4], "-");
                assert!(!accepts(slot, &unhex(row[3])), "{name}");
            }
            "normalized" => {
                assert!(!accepts(slot, &unhex(row[3])), "{name}");
                assert!(accepts(slot, &unhex(row[4])), "{name}");
            }
            "outside" => assert!(!accepts(slot, &unhex(row[4])), "{name}"),
            "extra" => assert!(accepts(slot, &unhex(row[4])), "{name}"),
            kind => panic!("unknown control {kind}"),
        }
    }
}

#[test]
fn invalid_typed_values_do_not_silently_change_shape() {
    let mut delay = replay::<ActionDelayer>(fixture!("populated-41.rmp"));
    delay.delayed_actions.0.swap(0, 1);
    assert!(encode(&delay).is_err());
    delay.delayed_actions.0[1].0 = delay.delayed_actions.0[0].0;
    assert!(encode(&delay).is_err());

    let mut pt = replay::<PriorityTracker>(fixture!("populated-53.rmp"));
    pt.pgp.0[1].0 = pt.pgp.0[0].0;
    assert!(encode(&pt).is_err());
    pt.pgp.0.clear();
    pt.prp.upper_a = Some(Seconds(f64::INFINITY.to_bits()));
    assert!(encode(&pt).is_err());
    pt.prp.upper_a = None;
    pt.gpa = None;
    let absent = encode(&pt).unwrap();
    pt.gpa = Some(Vec::new());
    assert_ne!(absent, encode(&pt).unwrap());

    assert!(encode(&action::Grouping::Priority(100_000_001)).is_err());
    assert!(encode(&action::Quantity(u64::MAX)).is_err());
    assert!(read::<action::Quantity>(b"\xab0.000000001").is_err());
    assert!(read::<action::Uint256>(b"\xa30xg").is_err());
    assert!(read::<action::Action>(b"\x81\xa4type\xa4Noop").is_err());
    let multi = std::str::from_utf8(fixture!("actions.tsv"))
        .unwrap()
        .lines()
        .find(|line| line.starts_with("multiSig\t"))
        .unwrap();
    let outer = unhex(multi.split('\t').nth(4).unwrap());
    assert!(read::<action::NestedAction>(&outer).is_err());
    let nested = action::NestedAction(Box::new(read::<action::Action>(&outer).unwrap()));
    assert!(encode(&nested).is_err());
}
