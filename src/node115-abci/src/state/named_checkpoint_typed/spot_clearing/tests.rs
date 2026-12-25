use super::*;
use metadata::{Decimals, QuoteTokenStatus, TokenId};
use outcomes::{OutcomeAction, TemplateRole};

macro_rules! packet {
    ($name:literal) => {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../research/work-items/RE-009-node115-abci-spot-clearing-checkpoint/",
            $name
        )
    };
}

const POPULATED: &[u8] = include_bytes!(packet!("locus-populated-2.rmp"));
const ALTERNATE: &[u8] = include_bytes!(packet!("locus-alternate-2.rmp"));
const MIXED: &[u8] = include_bytes!(packet!("mixed-options.rmp"));
const LARGE: &[u8] = include_bytes!(packet!("large-maps.rmp"));
const ORDERING: &[u8] = include_bytes!(packet!("order-and-bounds.rmp"));

fn write(value: &SpotClearinghouse) -> Result<Vec<u8>, ()> {
    let mut bytes = Vec::new();
    value.encode(&mut Writer(&mut bytes))?;
    Ok(bytes)
}

fn parse(bytes: &[u8]) -> Result<SpotClearinghouse, GuardError> {
    let mut c = Cursor { bytes, at: 0 };
    let value = SpotClearinghouse::read(&mut c, None)?;
    if c.at != bytes.len() {
        return Err(GuardError::Desync(bytes.len() - c.at));
    }
    Ok(value)
}

fn round_trip(bytes: &[u8]) -> SpotClearinghouse {
    let value = parse(bytes).unwrap();
    assert_eq!(write(&value).unwrap(), bytes);
    value
}

#[test]
fn populated_views_distinguish_price_limits_addresses_and_volume_types() {
    let x = round_trip(POPULATED);
    assert_eq!(x.meta.spot_infos[0].tokens, (1, 2));
    assert_eq!(x.meta.spot_infos[1].deploy_time, epoch());
    let t = &x.meta.token_infos[0];
    assert_eq!(
        (t.spec.sz_decimals, t.spec.wei_decimals),
        (Decimals(4), Decimals(7))
    );
    assert_eq!(t.annotation.as_ref().unwrap().keywords, ["a", "b"]);
    let token = TokenId(std::array::from_fn(|i| i as u8));
    assert_eq!(x.meta.token_id_to_token[&token], 4);
    assert_eq!(x.meta.quote_token_to_status[&4], QuoteTokenStatus::Disabled);
    assert_eq!(x.meta.ta2[&1].tes, User([1; 20]));
    assert_eq!(x.meta.ta2[&1].tea.0, [3; 20]);
    assert_eq!(x.user_states.0[0].0, User([7; 20]));
    let account = &x.user_states.0[0].1;
    assert_eq!(account.balances[&1].hold, Wei(20));
    let day = Day::parse("2024-01-02").unwrap();
    assert_eq!(account.daily[&day], AddCrossVolume { add: 55, cross: 66 });
    assert_eq!(
        x.daily_exchange_scaled_and_raw_vlms[&day],
        ScaledAndRawVolume { scaled: 1, raw: 2 }
    );
    assert_eq!(
        account.volume,
        ScaledAndRawVolume {
            scaled: 70,
            raw: 80
        }
    );
    assert_eq!(x.token_to_genesis[&4].existing_token_balances[&6], Wei(7));
    assert_eq!(x.token_to_max_supply[&1], Wei(u64::MAX));
    assert_eq!(x.evm_transfer_escrows[&User([9; 20])][&9], Wei(11));
    assert_eq!(x.eebl.as_ref().unwrap().m.0.get(), 4);
    for (index, adjustment) in [(8, i8::MIN), (9, i8::MAX)] {
        assert_eq!(
            x.token_to_pending_evm_contract[&index]
                .evm_extra_wei_decimals
                .0,
            adjustment
        );
    }
    let tracker = &x.meta.outr;
    let templates = &tracker.tem.ntt;
    assert_eq!(templates["q"].keywords.len(), 7);
    assert_eq!(templates["q"].role, TemplateRole::Question);
    assert!(matches!(
        templates["child"].role,
        TemplateRole::QuestionOutcome(_)
    ));
    assert!(matches!(
        templates["yesno"].role,
        TemplateRole::StandaloneOutcome(_)
    ));
    let roles = &tracker.dts[&User([6; 20])].sd;
    assert_eq!(roles.len(), 5);
    assert_eq!(
        roles[&OutcomeAction::SettleQuestion],
        BTreeSet::from([User([5; 20])])
    );
    assert_eq!(x.soh.sots.0[0].1.description, "yes");
}

#[test]
fn suppressed_zero_and_absent_annotation_differ_from_empty_record() {
    let x = round_trip(ALTERNATE);
    assert_eq!(x.native_token, None);
    assert_eq!(x.eec.time, epoch());
    assert!(x.eebl.is_none());
    assert!(x.meta.token_infos[0].annotation.is_none());
    assert!(x.meta.token_infos[1].annotation.is_some());
    assert_eq!(x.meta.token_infos[0].spec.sz_decimals, Decimals(u8::MAX));
    assert_eq!(x.meta.outr.mdod, 50);
    assert_eq!(x.meta.outr.mnaq, 1000);
    assert_eq!(x.user_states.0[0].1.volume, ScaledAndRawVolume::default());
    assert_eq!(
        x.user_states.0[1].1.volume,
        ScaledAndRawVolume { scaled: 0, raw: 7 }
    );
    assert_eq!(
        x.user_states.0[2].1.volume,
        ScaledAndRawVolume { scaled: 6, raw: 0 }
    );
}

#[test]
fn ordered_keys_queue_duplicates_float_bits_and_calendar_extremes() {
    let x = round_trip(ORDERING);
    let tracker = &x.meta.outr;
    assert_eq!(tracker.fs.0, 0x7ff8_0000_0000_0001);
    assert_eq!(tracker.ots.0[0].1.f.0, (-0.0_f64).to_bits());
    assert_eq!(tracker.otq.0, [(4, 5), (2, 1)]);
    assert_eq!(tracker.tto.0, [(3, 4), (2, 1)]);
    assert_eq!(tracker.qts.0[0].0, 3);
    assert_eq!(x.soh.sotq.0, [(2, 1), (1, 2)]);
    assert_eq!(x.soh.sqp, [3, 5, 2, 5]);
    assert_eq!(x.soh.sqpq, [3, 7, 1, 7]);
    let map = &x.daily_exchange_scaled_and_raw_vlms;
    let dates = ["-262143-01-01", "0000-02-29", "2024-02-01", "+262142-12-31"];
    assert!(
        map.keys()
            .copied()
            .eq(dates.map(|s| Day::parse(s).unwrap()))
    );
    assert_eq!(x.native_token, Some(u64::MAX));
    let limits = x.eebl.unwrap();
    assert_eq!((limits.n, limits.m.0.get()), (0, 1));
}

#[test]
fn nil_frozen_users_is_distinct_from_an_empty_or_populated_set() {
    let x = round_trip(MIXED);
    let tokens = &x.meta.token_infos;
    assert_eq!(tokens[0].frozen_users, None);
    assert_eq!(tokens[1].frozen_users, Some(BTreeSet::new()));
    assert_eq!(tokens[1].seeded_usdc, Some(Wei(0)));
    assert_eq!(tokens[1].full_name.as_deref(), Some("Aß水"));
    assert_eq!(x.meta.outr.fs.0, f64::NEG_INFINITY.to_bits());
    let populated = round_trip(POPULATED);
    assert_eq!(
        populated.meta.token_infos[0].frozen_users,
        Some(BTreeSet::from([User([4; 20])]))
    );
    let mut changed = x.clone();
    changed.meta.token_infos[0].frozen_users = Some(BTreeSet::new());
    let encoded = write(&changed).unwrap();
    assert_eq!(round_trip(&encoded), changed);
    let diff: Vec<_> = MIXED.iter().zip(&encoded).filter(|(a, b)| a != b).collect();
    assert_eq!(encoded.len(), MIXED.len());
    assert_eq!(diff, [(&0xc0, &0x90)]);
}

#[test]
fn larger_collections_keep_distinct_iteration_orders() {
    let x = round_trip(LARGE);
    assert_eq!(x.user_states.0.len(), 13);
    assert_eq!(x.user_states.0[0].0, User([13; 20]));
    assert_eq!(x.user_states.0[12].0, User([1; 20]));
    assert!(x.token_to_max_supply.keys().copied().eq(1..=13));
    assert!(x.meta.liquid_base_tokens.iter().copied().eq(1..=13));
    assert_eq!(x.spot_dusting_opted_out_users.first(), Some(&User([1; 20])));
    assert_eq!(x.eec.time.nanoseconds, 123_456_789);
    assert_eq!(x.eebl.unwrap().m.0.get(), u64::MAX);
}

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn replay_mutations_against_reader_and_two_named_writers() {
    let mut counts = [0; 2];
    for line in include_str!(packet!("controls.tsv")).lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        let bytes = match fields[1] {
            "populated" => POPULATED,
            "alternate" => ALTERNATE,
            "ordering" => ORDERING,
            "mixed" => MIXED,
            _ => panic!("unknown fixture"),
        };
        let pos = fields[2].parse::<usize>().unwrap();
        let old = hex(fields[3]);
        assert_eq!(bytes[pos..pos + old.len()], old);
        let mut changed = bytes.to_vec();
        changed.splice(pos..pos + old.len(), hex(fields[4]));
        assert_ne!(changed, bytes);
        let decoded = parse(&changed);
        match fields[5] {
            "reject" => {
                assert!(decoded.is_err(), "{}", fields[0]);
                counts[0] += 1;
            }
            "normalize" => {
                // Named mode may reject a noncanonical shape immediately.
                // Any shape it accepts must rewrite to the same canonical
                // value as the two target writers, failing the outer check.
                if let Ok(x) = decoded {
                    assert_eq!(write(&x).unwrap(), bytes, "{}", fields[0]);
                }
                counts[1] += 1;
            }
            _ => panic!("unknown outcome"),
        }
    }
    assert_eq!(counts, [22, 10]);
}

#[test]
fn reject_wrong_types_truncation_trailing_bytes_and_untyped_positions() {
    for data in [b"\xc3".as_slice(), b"\x01", b"\x80", b"\x90"] {
        assert!(parse(data).is_err());
    }
    for data in [POPULATED, ALTERNATE, ORDERING, MIXED, LARGE] {
        for end in 0..data.len() {
            assert!(parse(&data[..end]).is_err(), "truncated at {end}");
        }
        let mut trailing = data.to_vec();
        trailing.push(0xc0);
        assert_eq!(parse(&trailing), Err(GuardError::Desync(1)));
    }
    for line in include_str!(packet!("replay.tsv")).lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        assert!(parse(&hex(fields[4])).is_err()); // positional input
        assert!(parse(&hex(fields[6])).is_err()); // refused by #115
    }
}

#[test]
fn changing_the_owned_state_rewrites_data_and_refuses_duplicate_keys() {
    let mut x = round_trip(POPULATED);
    x.native_token = Some(127);
    let bytes = write(&x).unwrap();
    assert_eq!(bytes.len(), POPULATED.len());
    let delta: Vec<_> = POPULATED
        .iter()
        .copied()
        .zip(bytes.iter().copied())
        .filter(|(a, b)| a != b)
        .collect();
    assert_eq!(delta, [(12, 127)]);
    assert_eq!(round_trip(&bytes), x);
    x.meta.outr.tto.0.push((4, 99));
    assert!(write(&x).is_err());
}
