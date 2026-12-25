use super::*;

macro_rules! packet {
    ($file:literal) => {
        concat!(
            "../../../../../../research/work-items/RE-009-node115-abci-clearing-checkpoint/",
            $file
        )
    };
}

const MAIN: &[u8] = include_bytes!(packet!("locus-populated-1.rmp"));
const HIP: &[u8] = include_bytes!(packet!("locus-alternate-1.rmp"));

fn fixture(name: &str) -> &'static [u8] {
    match name {
        "populated" => MAIN,
        "alternate" => HIP,
        _ => panic!("unknown fixture {name}"),
    }
}

fn hex(data: &str) -> Vec<u8> {
    if data == "-" {
        return Vec::new();
    }
    assert_eq!(data.len() % 2, 0);
    (0..data.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&data[i..i + 2], 16).unwrap())
        .collect()
}

fn encode(value: &Clearinghouses) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    value.encode(&mut Writer(&mut out))?;
    Ok(out)
}

fn decode(bytes: &[u8]) -> Result<Clearinghouses, GuardError> {
    let mut cursor = Cursor { bytes, at: 0 };
    let value = Clearinghouses::read(&mut cursor, None)?;
    if cursor.at != bytes.len() {
        return Err(GuardError::Desync(bytes.len() - cursor.at));
    }
    Ok(value)
}

fn canonical(bytes: &[u8]) -> bool {
    decode(bytes).is_ok_and(|v| encode(&v).as_deref() == Ok(bytes))
}

#[test]
fn named_writers_round_trip() {
    for line in include_str!(packet!("replay.tsv")).lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        assert_eq!(fields[1..4], ["locus", "1", "cls"]);
        let bytes = fixture(fields[0]);
        assert_eq!(hex(fields[5]), bytes);
        let value = decode(bytes).unwrap();
        assert_eq!(value.0.len(), 1);
        assert_eq!(encode(&value).unwrap(), bytes);
        assert!(!canonical(&hex(fields[4])));
        assert!(decode(&hex(fields[6])).is_err());
    }
    for line in include_str!(packet!("additional.tsv")).lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        let bytes = hex(fields[2]);
        let value = decode(&bytes).unwrap_or_else(|e| panic!("{} {e:?}", fields[0]));
        assert_eq!(encode(&value).unwrap(), bytes, "{}", fields[0]);
        match fields[0] {
            "empty" => assert!(value.0.is_empty()),
            "two-rows" => {
                assert_eq!(value.0.len(), 2);
                assert!(matches!(value.0[0].moh, MainOrHip3::Main(_)));
                assert!(matches!(value.0[1].moh, MainOrHip3::Hip3(_)));
            }
            "mixed-oracle" => {
                assert_eq!(value.0.len(), 2);
                let row = &value.0[1];
                assert_eq!(row.meta.universe[0].name, "Φ");
                assert_eq!(row.oracle.prices.len(), 2);
                assert_eq!(row.oracle.msoe.ema[&1].n_samples, 7);
                assert_eq!(row.oracle.lmpe[&9].n_samples, 4);
                assert_eq!(row.oracle.pmpo[&5].0.get(), 7);
                assert_eq!(row.oracle.pmep[&6].0.get(), 9);
            }
            "actions" => {
                let MainOrHip3::Hip3(hip) = &value.0[0].moh else {
                    panic!()
                };
                assert_eq!(hip.schema.sub_deployers.len(), 23);
                assert!(hip.star.is_some());
            }
            "boundaries" => {
                assert_eq!(value.0[0].total_net_deposit, Signed(i64::MIN));
                assert_eq!(value.0[0].usdc_ntl_scale.0, Float(0x7ff8000011223344));
                assert_eq!(value.0[0].max_withdraw_leverage.0.get(), 255);
            }
            _ => assert_eq!(value.0.len(), 1),
        }
    }
}

#[test]
fn signed_values_order_and_omissions() {
    let value = decode(MAIN).unwrap();
    let row = &value.0[0];
    assert_eq!(row.total_net_deposit, Signed(-40000));
    assert_eq!(row.total_non_bridge_deposit, u64::MAX);
    assert_eq!(row.usdc_ntl_scale, Scale(Float(1.25f64.to_bits())));
    assert_eq!(
        row.halted_assets.iter().copied().collect::<Vec<_>>(),
        [3, 5, 10]
    );
    assert_eq!(
        row.daily_exchange_scaled_and_raw_vlms[&Day::parse("2024-02-29").unwrap()].scaled,
        36
    );
    assert!(Day::parse("2023-02-29").is_err());
    let entries = &row.user_states.user_to_state.0;
    assert_eq!(entries[0].0, User([2; 20]));
    assert_eq!(entries[1].0, User([1; 20]));
    assert_eq!(entries[1].1.last_time, epoch());
    let pos = &entries[0].1.positions;
    assert_eq!(pos.open, 4);
    assert_eq!(pos.positions[&12].funding.since_open, Signed(-2));
    assert_eq!(pos.positions[&3].table.0.get(), 20);
    let key = ReferenceKey::Perp(4, OracleKind::Mark);
    assert_eq!(row.oracle.reference.configs.changes[&key].c, Some(false));
    let value = decode(HIP).unwrap();
    assert_eq!(value.0[0].usdc_ntl_scale, Scale(Float(1 << 63)));
    let MainOrHip3::Hip3(hip) = &value.0[0].moh else {
        panic!()
    };
    assert_eq!(
        hip.fees.0.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
        [2, 1, 7]
    );
    assert_eq!(hip.star.as_ref().unwrap().approved[&User([3; 20])], None);
}

#[test]
fn target_mutations() {
    let mut totals = [0; 3];
    for line in include_str!(packet!("controls.tsv")).lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        let mut raw = fixture(fields[1]).to_vec();
        let start: usize = fields[2].parse().unwrap();
        let old = hex(fields[3]);
        assert_eq!(&raw[start..][..old.len()], old);
        raw.splice(start..start + old.len(), hex(fields[4]));
        let pos = match fields[5] {
            "refuse" => 0,
            "rewrite" => 1,
            "accept" => 2,
            name => panic!("{name}"),
        };
        totals[pos] += 1;
        assert_eq!(canonical(&raw), pos == 2, "{}", fields[0]);
    }
    assert_eq!(totals, [50, 6, 6]);
}

#[test]
fn edits_are_typed_and_checked() {
    let mut rows = decode(MAIN).unwrap();
    rows.0[0].total_net_deposit = Signed(-33);
    rows.0[0].user_states.user_to_state.0[0].1.balance = Signed(0);
    let changed = encode(&rows).unwrap();
    assert_ne!(changed, MAIN);
    assert_eq!(decode(&changed).unwrap(), rows);
    rows.0[0].user_states.user_to_state.0[0].0 = User([1; 20]);
    assert!(encode(&rows).is_err());

    let mut rows = decode(MAIN).unwrap();
    rows.0[0]
        .meta
        .margin_tables
        .values_mut()
        .last()
        .unwrap()
        .tiers
        .0
        .reverse();
    assert!(encode(&rows).is_err());

    let mut rows = decode(HIP).unwrap();
    let MainOrHip3::Hip3(hip) = &mut rows.0[0].moh else {
        panic!()
    };
    hip.fees.0[0].0 = 1;
    assert!(encode(&rows).is_err());
}

#[test]
fn framing_and_truncations() {
    for value in [MAIN, HIP] {
        for i in 0..value.len() {
            assert!(decode(&value[..i]).is_err(), "prefix {i}");
        }
        let mut trailing = value.to_vec();
        trailing.push(0xc0);
        assert_eq!(decode(&trailing), Err(GuardError::Desync(1)));
    }
}
