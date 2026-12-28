//! Synthetic #115 records at the action serializers and signature recovery calls.
use action_wire::{
    eip712::ChainSelector,
    user::{
        nested::global::*, ContainerMode, DataMode, MultiSigPayload, NamedAction, SignedAction,
        VoteGlobalSelector,
    },
    ActionContext,
};

const CASES: &str =
    include_str!("../../../research/work-items/RE-005-node115-global-votes/records.tsv");
const CONTEXT: ActionContext = ActionContext {
    chain: ChainSelector::Mainnet,
    nonce: 0x0123456789abcdef,
    vault_address: None,
    expires_after: None,
};
fn bytes(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}
fn block<const N: usize>(start: usize) -> [u8; N] {
    std::array::from_fn(|i| (i + start) as u8)
}

#[test]
fn global_votes_match_both_modes_and_signing_paths() {
    let cases = CASES;
    let mut different = 0;
    let payload = MultiSigPayload {
        payload_multi_sig_user: block(21),
        outer_signer: block(41),
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut variants = std::collections::BTreeSet::new();
    for line in cases.lines().skip(1) {
        let r: Vec<_> = line.split('\t').collect();
        let word: u64 = r[0].parse().unwrap();
        let case: usize = r[1].parse().unwrap();
        assert!(seen.insert((word, case)));
        variants.insert(word);
        let compact = bytes(r[2]);
        let named = bytes(r[3]);
        let action =
            GlobalVote::decode(&compact).unwrap_or_else(|| panic!("compact {word} case {case}"));
        let selector = VoteGlobalSelector::from_native_word(word).unwrap();
        assert_eq!(action.selector(), selector);
        assert_eq!(GlobalVote::decode(&named).as_ref(), Some(&action));
        if compact != named {
            different += 1;
        }
        check_fields(&action, word, case);
        let map = NamedAction::parse(&named).unwrap();
        assert_eq!(map.vote_global(), Some(selector));
        assert_eq!(NamedAction::parse(&compact).is_some(), compact == named);
        for (i, extra) in [None, Some(payload)].into_iter().enumerate() {
            let expected = bytes(r[4 + i]);
            assert_eq!(
                map.signing_digest(&CONTEXT, extra).unwrap().as_slice(),
                expected
            );
            assert_eq!(
                action.signing_digest(&CONTEXT, extra).unwrap().as_slice(),
                expected
            );
        }
        for (mode, wire) in [
            (ContainerMode::Array, &compact),
            (ContainerMode::Map, &named),
        ] {
            assert_eq!(&action.encode(mode).unwrap(), wire);
            let signed = SignedAction {
                action: wire,
                signature: [0; 65],
                vault_address: None,
                nonce: CONTEXT.nonce,
                expires_after: None,
                is_frontend: false,
            };
            assert_eq!(
                signed.signing_body(DataMode::Binary, &mut []).unwrap(),
                named
            );
            for cut in 0..wire.len() {
                assert!(GlobalVote::decode(&wire[..cut]).is_none());
            }
            let mut corrupt = wire.clone();
            corrupt[0] -= 1;
            assert!(GlobalVote::decode(&corrupt).is_none());
            corrupt[0] += 1;
            corrupt.push(0xc0);
            assert!(GlobalVote::decode(&corrupt).is_none());
        }
    }
    assert_eq!(seen.len(), 572);
    assert_eq!(variants.len(), 133);
    assert_eq!(different, 210);
}

fn check_fields(vote: &GlobalVote<'_>, word: u64, case: usize) {
    let value = [0, 128, 1u64 << 32, u64::MAX, 127, 256, 1u64 << 63, 65536][case % 8];
    let n = [0, 1, 2, 16, 3, 5, 7, 11][case % 8];
    match (word, vote) {
        (0 | 1 | 3, GlobalVote::DD_r(v)) => {
            assert_eq!(v.t, value);
            assert_eq!(v.b, (word == 1).then_some(value));
            assert_eq!(v.s.is_some(), case & 1 == 1);
            assert_eq!(v.ub.is_some(), case & 2 != 0);
            assert_eq!(v.us.is_some(), case & 4 != 0);
            assert_eq!(v.y.is_none(), case % 4 == 1);
        }
        (10, GlobalVote::DD_t(v)) => {
            assert_eq!(v.u, block(case));
            assert_eq!(v.a.token, value);
            assert_eq!(v.a.amount.is_none(), case == 1);
        }
        (16, GlobalVote::DD_rl(v)) => {
            assert_eq!(v.pmbm.map(|v| v.get()), (case != 0).then_some(value));
            assert_eq!(v.ubglm.is_none(), case < 2);
            assert_eq!(v.ubulm.is_none(), matches!(case, 0 | 2));
        }
        (28, GlobalVote::j(items)) => {
            assert_eq!(items.len(), n);
            for (i, (name, b)) in items.iter().enumerate() {
                assert_eq!(*name, format!("key{i}π{case}"));
                assert_eq!(*b, 255 - i as u8);
            }
        }
        (30, GlobalVote::l(assets)) => {
            assert_eq!(assets.len(), n.min(11));
            assert!(assets.windows(2).all(|w| w[0] < w[1]));
        }
        (36, GlobalVote::r(rows)) => {
            assert_eq!(rows.len(), n);
            for (i, (id, flag)) in rows.iter().enumerate() {
                assert_eq!(*id, [1 + i as u8; 32]);
                assert_eq!(*flag, i % 2 == 1);
            }
        }
        (46, GlobalVote::B((user, id))) => {
            assert_eq!(*user, block(case));
            assert_eq!(*id, (case % 2 == 1).then_some(value as u32));
        }
        (50, GlobalVote::F(VoteF(k, f))) => {
            assert_eq!(*k, [FKey::H, FKey::R, FKey::S][case / 3]);
            assert_eq!(matches!(f, FValue::D), case % 3 == 2);
        }
        (52, GlobalVote::H(v)) => {
            assert_eq!(v.v, block(case));
            assert_eq!(v.p, case & 1 != 0);
            assert_eq!(v.a, Some(case & 2 != 0));
            assert_eq!(v.w, Some(case & 4 != 0));
            assert_eq!(v.s, [Some(Side::D), Some(Side::U), None][case % 3]);
        }
        (56, GlobalVote::L(v)) => {
            assert_eq!(v.a.len(), n);
            assert_eq!(v.r.len(), n);
            assert_eq!(v.t, value);
        }
        (59, GlobalVote::O(v)) => assert_eq!(v.c, block(case)),
        (69, GlobalVote::aa((ip, flag))) => {
            assert_eq!(ip.octets(), [192, 0, 2, case as u8]);
            assert_eq!(*flag, case % 2 == 1);
        }
        (95, GlobalVote::BB(v)) => match (case, v) {
            (0 | 3, UpperBb::I(values)) => assert_eq!(values.len(), n),
            (1, UpperBb::LowerL(a)) => assert_eq!(a.a, block(case)),
            (2, UpperBb::UpperL(true))
            | (4, UpperBb::D)
            | (5, UpperBb::B)
            | (6, UpperBb::O(true)) => (),
            _ => panic!("BB {case}"),
        },
        (109, GlobalVote::TT(v)) => {
            assert_eq!(v.o.len(), n);
            assert_eq!(v.s.len(), n);
            for (i, ((asset, item), (key, other))) in v.o.iter().zip(&v.s).enumerate() {
                assert_eq!(*asset, format!("asset{i}π{case}"));
                assert_eq!(item, other);
                assert_eq!(*key, [ScalarKey::UsdtUsdcPx, ScalarKey::NativePx][i % 2]);
            }
        }
        (114, GlobalVote::YY(v)) => assert_eq!(v.is_none(), case == 19),
        (120, GlobalVote::ggg(items))
        | (122, GlobalVote::iii(items))
        | (129, GlobalVote::ppp(items)) => {
            assert_eq!(items.len(), n);
            for (i, (_, s)) in items.iter().enumerate() {
                assert_eq!(s.is_none(), i % 2 == 1);
            }
        }
        (130, GlobalVote::qqq(v)) => {
            assert_eq!(v.as_ref().map(|x| x.m.get()), (value != 0).then_some(value))
        }
        _ => (),
    }
}
#[test]
fn invalid_vote_payloads_and_mixed_modes_fail() {
    let record = |word: u64, case: usize, col: usize| {
        bytes(
            CASES
                .lines()
                .find(|l| l.starts_with(&format!("{word}\t{case}\t")))
                .unwrap()
                .split('\t')
                .nth(col)
                .unwrap(),
        )
    };
    for (word, case, old, bad) in [
        (0, 0, "min_rate", "min_Rate"),
        (10, 0, "borrow", "Borrow"),
        (50, 1, "H", "h"),
        (59, 2, "unregister", "Unregister"),
        (109, 1, "usdtUsdcPx", "usdtUsdcPX"),
        (114, 13, "D", "d"),
    ] {
        let mut b = record(word, case, 3);
        let i = b
            .windows(old.len())
            .position(|w| w == old.as_bytes())
            .unwrap();
        b[i..i + old.len()].copy_from_slice(bad.as_bytes());
        assert!(GlobalVote::decode(&b).is_none());
        assert!(NamedAction::parse(&b).is_none());
    }
    let mut b = record(58, 0, 3);
    assert_eq!(b.pop(), Some(0xc0));
    b.push(0);
    assert!(GlobalVote::decode(&b).is_none());
    let mut b = record(0, 0, 2);
    let p = b.iter().position(|&v| v == 0x94).unwrap();
    b[p] = 0x84;
    assert!(GlobalVote::decode(&b).is_none());
    let mut b = record(28, 0, 2);
    assert_eq!(b.pop(), Some(0x90));
    b.extend([0xdd, 255, 255, 255, 255]);
    assert!(GlobalVote::decode(&b).is_none());
}

const TT_SETTINGS: &str =
    include_str!("../../../research/work-items/RE-010-i3912-tt-optional-settings-115/settings.tsv");

#[test]
fn tt_optional_fields_match_both_node_writers() {
    let mut count = 0;
    for (i, row) in TT_SETTINGS.lines().skip(1).enumerate() {
        let fields: Vec<_> = row.split('\t').collect();
        assert_eq!(fields[0].parse::<usize>().unwrap(), i);
        let compact = bytes(fields[1]);
        let named = bytes(fields[2]);
        let vote = GlobalVote::decode(&compact).unwrap_or_else(|| panic!("compact TT case {i}"));
        assert_eq!(GlobalVote::decode(&named).as_ref(), Some(&vote));
        assert_eq!(vote.encode(ContainerMode::Array).unwrap(), compact);
        assert_eq!(vote.encode(ContainerMode::Map).unwrap(), named);
        assert_eq!(
            NamedAction::parse(&named).unwrap().vote_global(),
            Some(vote.selector())
        );
        let GlobalVote::TT(tt) = vote else {
            panic!("wrong selector for case {i}")
        };
        let setting = |index: usize| {
            let flags = [Some(false), Some(true), None];
            Setting {
                m: [Some(TtMode::E), Some(TtMode::A), Some(TtMode::D), None][index / 9],
                n: None,
                r: None,
                k: flags[index / 3 % 3],
                c: flags[index % 3],
            }
        };
        assert_eq!(tt.d, setting(i));
        assert_eq!(tt.o, [("asset0π1", setting((i + 1) % 36))]);
        assert_eq!(tt.s, [(ScalarKey::UsdtUsdcPx, setting(35 - i))]);
        count += 1;
    }
    assert_eq!(count, 36);
}

#[test]
fn tt_nil_preserves_field_count_and_does_not_accept_integer_flags() {
    let last = TT_SETTINGS.lines().last().unwrap();
    let fields: Vec<_> = last.split('\t').collect();
    let named = bytes(fields[2]);
    for key in [b'm', b'k', b'c'] {
        let pos = named
            .windows(3)
            .position(|w| w == [0xa1, key, 0xc0])
            .unwrap();
        let mut bad = named.clone();
        bad[pos + 2] = 0;
        assert!(GlobalVote::decode(&bad).is_none());
        assert!(NamedAction::parse(&bad).is_none());
        let mut missing = named.clone();
        let header = missing.iter().position(|&v| v == 0x85).unwrap();
        missing[header] = 0x84;
        missing.drain(pos..pos + 3);
        assert!(GlobalVote::decode(&missing).is_none());
    }
    let mut compact = bytes(fields[1]);
    let header = compact.iter().position(|&v| v == 0x95).unwrap();
    assert_eq!(&compact[header + 1..header + 6], &[0xc0; 5]);
    compact[header] = 0x94;
    compact.remove(header + 5);
    assert!(GlobalVote::decode(&compact).is_none());
}

const OPTIONAL_FIELDS: &str =
    include_str!("../../../research/work-items/RE-010-i3912-global-optional-fields-115/fields.tsv");

#[test]
fn optional_h_hh_qq_fields_match_node_writers() {
    let flags = [Some(false), Some(true), None];
    let mut count = [0; 3];
    for row in OPTIONAL_FIELDS.lines().skip(1) {
        let fields: Vec<_> = row.split('\t').collect();
        let word = fields[0].parse::<u64>().unwrap();
        let tags = bytes(fields[1]);
        let compact = bytes(fields[2]);
        let named = bytes(fields[3]);
        let vote =
            GlobalVote::decode(&compact).unwrap_or_else(|| panic!("compact {word} {tags:?}"));
        assert_eq!(GlobalVote::decode(&named).as_ref(), Some(&vote));
        assert_eq!(
            vote.selector(),
            VoteGlobalSelector::from_native_word(word).unwrap()
        );
        assert_eq!(vote.encode(ContainerMode::Array).unwrap(), compact);
        assert_eq!(vote.encode(ContainerMode::Map).unwrap(), named);
        assert_eq!(
            NamedAction::parse(&named).unwrap().vote_global(),
            Some(vote.selector())
        );
        match (vote, tags.as_slice()) {
            (GlobalVote::H(v), &[p, a, w, s]) => {
                assert_eq!(v.p, p == 1);
                assert_eq!(v.a, flags[a as usize]);
                assert_eq!(v.w, flags[w as usize]);
                assert_eq!(v.s, [Some(Side::D), Some(Side::U), None][s as usize]);
                count[0] += 1;
            }
            (GlobalVote::HH(v), &[m]) => {
                let modes = [Some(HhMode::E), Some(HhMode::X), Some(HhMode::D), None];
                assert_eq!(v.m, modes[m as usize]);
                count[1] += 1;
            }
            (GlobalVote::QQ(v), &[e, a]) => {
                assert_eq!(v.e, flags[e as usize]);
                assert_eq!(v.a, flags[a as usize]);
                count[2] += 1;
            }
            _ => panic!("unexpected vote or tags for {word}"),
        }
    }
    assert_eq!(count, [54, 4, 9]);
}

#[test]
fn optional_votes_reject_integer_flags_and_nil_for_required_p() {
    for (word, key, bad) in [
        ("52", b'p', 0xc0),
        ("52", b'a', 1),
        ("52", b'w', 0),
        ("100", b'm', 3),
        ("107", b'e', 0),
        ("107", b'a', 1),
    ] {
        let row = OPTIONAL_FIELDS
            .lines()
            .find(|line| line.split('\t').next() == Some(word))
            .unwrap();
        let mut data = bytes(row.split('\t').nth(3).unwrap());
        let i = data.windows(2).position(|w| w == [0xa1, key]).unwrap();
        let length = if key == b'm' { 2 } else { 1 };
        data.splice(i + 2..i + 2 + length, [bad]);
        assert!(GlobalVote::decode(&data).is_none());
        assert!(NamedAction::parse(&data).is_none());
    }
}
