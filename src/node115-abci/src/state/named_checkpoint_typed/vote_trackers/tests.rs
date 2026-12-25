use super::*;
use std::fmt::Debug;

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!(
            "../../../../../../research/work-items/RE-009-node115-abci-vote-checkpoint/",
            $name
        ))
    };
}

const MAIN: [(&[u8], &[u8]); 4] = [
    (fixture!("populated-32.rmp"), fixture!("alternate-32.rmp")),
    (fixture!("populated-39.rmp"), fixture!("alternate-39.rmp")),
    (fixture!("populated-56.rmp"), fixture!("alternate-56.rmp")),
    (fixture!("populated-57.rmp"), fixture!("alternate-57.rmp")),
];

fn decode<T: Value>(bytes: &[u8]) -> Result<T, GuardError> {
    let mut c = Cursor { bytes, at: 0 };
    let value = T::read(&mut c, None)?;
    if c.at != bytes.len() {
        return Err(GuardError::Desync(bytes.len() - c.at));
    }
    Ok(value)
}

fn encode<T: Encode>(value: &T) -> Vec<u8> {
    let mut emitted = Vec::new();
    value.encode(&mut Writer(&mut emitted)).unwrap();
    emitted
}

fn canonical<T: Value + Encode>(bytes: &[u8]) -> bool {
    decode::<T>(bytes).is_ok_and(|v| encode(&v) == bytes)
}

fn admitted(index: &str, bytes: &[u8]) -> bool {
    match index {
        "32" => canonical::<Vtg>(bytes),
        "39" => canonical::<ValidatorL1VoteTracker>(bytes),
        "56" | "57" => canonical::<HashSignatureTracker>(bytes),
        _ => panic!("unexpected vote slot {index}"),
    }
}

fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn two<T: Value + Encode + Eq + Debug>((first, second): (&[u8], &[u8])) -> (T, T) {
    let a = decode::<T>(first).unwrap();
    let b = decode::<T>(second).unwrap();
    assert_ne!(a, b);
    assert_eq!(encode(&a), first);
    assert_eq!(encode(&b), second);
    for bytes in [first, second] {
        for n in 0..bytes.len() {
            assert!(decode::<T>(&bytes[..n]).is_err(), "cut at {n}");
        }
        let mut longer = bytes.to_vec();
        longer.push(0xc0);
        assert!(matches!(decode::<T>(&longer), Err(GuardError::Desync(1))));
        let mut bad = bytes.to_vec();
        bad[2] ^= 1;
        assert!(decode::<T>(&bad).is_err());
        let mut overlong = bytes.to_vec();
        let len = overlong[1] & 31;
        overlong.splice(1..2, [0xd9, len]);
        assert!(!canonical::<T>(&overlong));
    }
    (a, b)
}

fn mutated<T: Value + Encode + Eq + Debug>(original: &[u8], value: T) {
    let data = encode(&value);
    assert_ne!(data, original);
    assert_eq!(decode::<T>(&data).unwrap(), value);
}

#[test]
fn global_action_keys_and_two_voter_kinds() {
    let (mut vtg, alternate) = two::<Vtg>(MAIN[0]);
    let state = &vtg.i[&Nil];
    let key = GlobalAction::QuarantineUser((User([2; 20]), true));
    assert_eq!(state.qst, Quorum::Resolved(key.clone()));
    assert_eq!(state.vts.keys().next(), Some(&GlobalAction::LowerT));
    assert_eq!(state.vts[&key].vks[&Digest([7; 32])], Nil);
    assert_eq!(state.vts[&key].hvs[&User([6; 20])], Nil);
    assert_eq!(alternate.name, "é");
    assert_eq!(alternate.i[&Nil].qst, Quorum::Unresolved);
    assert!(
        alternate.i[&Nil]
            .vts
            .contains_key(&GlobalAction::LowerB(u64::MAX))
    );
    vtg.i.get_mut(&Nil).unwrap().qst = Quorum::Resolved(GlobalAction::LowerT);
    mutated(MAIN[0].0, vtg);
}

#[test]
fn validator_actions_and_null_quorum() {
    let (mut tracker, alternate) = two::<ValidatorL1VoteTracker>(MAIN[1]);
    assert_eq!(
        tracker.at2.keys().next(),
        Some(&ValidatorAction::D("1.5".to_string()))
    );
    let key = ValidatorAction::QuarantineUser((User([4; 20]), true));
    let item = &tracker.at2[&key];
    assert!(item.qre);
    assert_eq!(item.sta.vas[&User([1; 20])], Wei(u64::MAX));
    assert_eq!(item.vtr.i[&Nil].qst, Quorum::Resolved(Nil));
    assert_eq!(item.vtr.i[&Nil].vts[&Nil].vks[&User([2; 20])], Nil);
    assert_eq!(item.vtr.i[&Nil].vts[&Nil].hvs[&User([3; 20])], Nil);
    assert_eq!(item.vtr.hsc.i, Float((-0.0_f64).to_bits()));
    assert!(!alternate.active);
    let Some(ValidatorAction::ModifyAqav2(fields)) = alternate.at2.keys().next() else {
        panic!("missing E action");
    };
    assert_eq!(fields.token, 65536);
    assert_eq!(fields.evm_rebalance_contract, User([4; 20]));
    tracker.at2.get_mut(&key).unwrap().qre = false;
    mutated(MAIN[1].0, tracker);
}

#[test]
fn signature_words_vector_and_map_orders() {
    for (index, name) in [(2, "lhvt"), (3, "advt")] {
        let (mut tracker, alternate) = two::<HashSignatureTracker>(MAIN[index]);
        assert_eq!(tracker.tracker.name, name);
        assert_eq!(tracker.highest_quorum_height, 256);
        assert_eq!(
            tracker.tracker.i.keys().copied().collect::<Vec<_>>(),
            [3, 7]
        );
        assert_eq!(
            tracker.qrs.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
            [7, 3]
        );
        let signature = &tracker.qrs[0].1.a[&User([2; 20])];
        assert_eq!(signature.r[0], 10);
        assert_eq!(&signature.s[..2], &[0x34, 0x12]);
        assert_eq!(tracker.h.l, Some(Digest([1; 32])));
        assert_eq!(tracker.tracker.i[&7].qst, Quorum::Resolved(Digest([5; 32])));
        assert_eq!(alternate.adu, Seconds((-0.0_f64).to_bits()));
        let set = &alternate.tracker.i[&u64::MAX].vts[&Digest([0xab; 32])];
        let sig = &set.vks[&Digest([4; 32])];
        assert_eq!(sig.r, [0; 32]);
        assert_eq!(sig.s, [255; 32]);
        assert_eq!(sig.v, 255);
        tracker.qrs[0].1.a.get_mut(&User([2; 20])).unwrap().s[31] = 0x80;
        tracker.qrs.swap(0, 1);
        mutated(MAIN[index].0, tracker);
    }
}

#[test]
fn malformed_words_and_negative_or_nonfinite_delays() {
    for word in ["", "0x", "1", "0x00", "0xA", "0x-1", "0xgg"] {
        let mut data = Vec::new();
        let mut w = Writer(&mut data);
        w.record([("r", &word), ("s", &"0x0"), ("v", &1u64)])
            .unwrap();
        assert!(decode::<signatures::Signature>(&data).is_err(), "{word:?}");
    }
    for word in ["0x0".to_owned(), "0x".to_owned() + &"f".repeat(65)] {
        assert!(decode::<Digest>(&encode(&word)).is_err());
    }
    let mut tracker = decode::<HashSignatureTracker>(MAIN[2].1).unwrap();
    for x in [-1.0, f64::INFINITY, f64::NAN] {
        tracker.adu = Seconds(x.to_bits());
        assert!(tracker.encode(&mut Writer(&mut Vec::new())).is_err());
    }
}

#[test]
fn all_observed_action_tags_and_named_variants() {
    let mut global = BTreeSet::new();
    let mut validator = BTreeSet::new();
    let mut outcomes = BTreeSet::new();
    for line in std::str::from_utf8(fixture!("variants.tsv"))
        .unwrap()
        .lines()
        .skip(1)
    {
        let fields: Vec<_> = line.split('\t').collect();
        let (name, index, bytes) = (fields[0], fields[1], unhex(fields[3]));
        assert!(admitted(index, &bytes), "{name} (slot {index})");
        if let Some(tag) = name.strip_prefix("global-") {
            global.insert(tag);
        } else if let Some(tag) = name.strip_prefix("key-val-") {
            validator.insert(tag);
        } else if let Some(tag) = name.strip_prefix("key-out-") {
            outcomes.insert(tag);
        }
    }
    assert_eq!(
        (global.len(), validator.len(), outcomes.len()),
        (114, 7, 13)
    );
}

#[test]
fn refused_visitor_inputs_and_noncanonical_alternatives() {
    for line in std::str::from_utf8(fixture!("refused.tsv"))
        .unwrap()
        .lines()
        .skip(1)
    {
        let fields: Vec<_> = line.split('\t').collect();
        assert!(!admitted(fields[1], &unhex(fields[2])), "{}", fields[0]);
    }
    for line in std::str::from_utf8(fixture!("replay.tsv"))
        .unwrap()
        .lines()
        .skip(1)
    {
        let fields: Vec<_> = line.split('\t').collect();
        assert!(!admitted(fields[2], &unhex(fields[4])));
        assert!(admitted(fields[2], &unhex(fields[5])));
        assert!(!admitted(fields[2], &unhex(fields[6])));
    }
}
