//! RE-007 #3920. Exercise the live row conversion with #115 reader inputs.
//! The companion dex_metadata_reader_emulated test compares the prefix
//! reader's complete state, fee bits, error text and position to every row.

use dex_registry::{
    disabled_state_codec::DisabledState,
    metadata_reader::{read_dex_metadata, GrowthMode, MetadataRead, Stamp, EPOCH},
    registry::{created_hip3_metadata, DexRegistry, Pdi, RegistryError},
    reload::{decode_exact, ReloadError},
    schema::{DexMetadata, WireMode},
    schema_reader::ReadError,
};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-007-i3920-dex-metadata-reader/oracle.tsv");

fn rows() -> impl Iterator<Item = (&'static str, Vec<u8>, usize, &'static str)> {
    ORACLE.lines().skip(1).map(|line| {
        let mut fields = line.split('\t');
        let name = fields.next().unwrap();
        let hex = fields.next().unwrap();
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let consumed = fields.next().unwrap().parse().unwrap();
        (name, bytes, consumed, fields.next().unwrap())
    })
}

fn input(name: &str) -> Vec<u8> {
    rows().find(|r| r.0 == name).expect(name).1
}

fn save(row: &DexMetadata) -> Vec<u8> {
    let mut out = Vec::new();
    row.encode_msgpack(WireMode::Map, &mut out);
    out
}

// Derived PartialEq equates both signs of zero and rejects identical NaNs.
// Compare fs as bits, then use structural equality on all remaining fields.
fn compare(mut first: MetadataRead, mut second: MetadataRead, name: &str) {
    let fee_bits = |row: &mut MetadataRead| -> Vec<u64> {
        let MetadataRead::Hip3 { df, .. } = row else {
            return vec![];
        };
        df.iter_mut()
            .map(|(_, fee)| std::mem::take(&mut fee.fs).to_bits())
            .collect()
    };
    assert_eq!(fee_bits(&mut first), fee_bits(&mut second), "{name}");
    assert_eq!(first, second, "{name}");
}

#[test]
fn replay_every_reader_input_and_round_trip_each_accepted_prefix() {
    let (mut main, mut hip3, mut rejected, mut trailing, mut writer) = (0, 0, 0, 0, 0);
    for (name, bytes, consumed, expected) in rows() {
        let prefix = read_dex_metadata(&bytes);
        assert_eq!(prefix.consumed, consumed, "{name}");
        if expected.starts_with("err") {
            let error = prefix.result.unwrap_err();
            assert_eq!(
                decode_exact(&bytes).unwrap_err(),
                ReloadError::Read { error, consumed },
                "{name}"
            );
            rejected += 1;
            continue;
        }
        if consumed != bytes.len() {
            assert_eq!(name, "hip3-trailing");
            assert_eq!(
                decode_exact(&bytes).unwrap_err(),
                ReloadError::TrailingBytes { consumed }
            );
            trailing += 1;
        }
        let row = decode_exact(&bytes[..consumed]).expect(name);
        match &row {
            DexMetadata::Main { .. } => {
                assert!(expected.starts_with("main "));
                main += 1;
            }
            DexMetadata::Hip3 { .. } => {
                assert!(expected.starts_with("hip3 "));
                hip3 += 1;
            }
        }
        let persisted = save(&row);
        if name.starts_with("writer-map-") {
            assert_eq!(persisted, bytes, "{name}");
            writer += 1;
        }
        let read = read_dex_metadata(&persisted);
        assert_eq!(read.consumed, persisted.len(), "{name}");
        compare(prefix.result.expect(name), read.result.expect(name), name);
        assert_eq!(
            save(&decode_exact(&persisted).expect(name)),
            persisted,
            "{name}"
        );
    }
    assert_eq!(
        (main, hip3, rejected, trailing, writer),
        (27, 219, 1961, 1, 26)
    );
}

#[test]
fn ordered_pairs_and_extreme_times_preserve_all_bits() {
    let mut record = read_dex_metadata(&input("writer-map-hip3-111"))
        .result
        .unwrap();
    let MetadataRead::Hip3 {
        df,
        backstop,
        state,
        ..
    } = &mut record
    else {
        unreachable!()
    };
    let min = Stamp {
        year: -262_143,
        ..EPOCH
    };
    let max = Stamp {
        year: 262_142,
        ordinal: 365,
        secs: 86_399,
        nanos: 1_999_999_999,
    };
    state.last_settlement_time = min;
    state.deploy_time = max;
    state.n_reserve_deployments_used = u64::MAX;
    backstop[0].1 = u64::MAX;
    df[0].0 = u64::MAX;
    df[0].1.fs = f64::from_bits(0xfff8_0000_0000_005a);
    df[0].1.lct = Some(max);
    df[1].1.fs = -0.0;
    df[1].1.gm = GrowthMode::Disabled;
    df[1].1.lct = Some(min);
    let bytes = save(&DexMetadata::try_from(record.clone()).unwrap());
    assert!(bytes
        .windows(32)
        .any(|w| w == b"+262142-12-31T23:59:60.999999999"));
    compare(
        record,
        read_dex_metadata(&bytes).result.unwrap(),
        "extremes",
    );
    assert_eq!(save(&decode_exact(&bytes).unwrap()), bytes);
}

#[test]
fn invalid_hand_built_rows_cannot_be_persisted_as_another_record() {
    let full = read_dex_metadata(&input("writer-map-hip3-111"))
        .result
        .unwrap();
    let bad = Stamp {
        nanos: 1_000_000_000,
        ..EPOCH
    };
    for index in 0..6 {
        let mut record = full.clone();
        let MetadataRead::Hip3 {
            state,
            backstop,
            df,
            ..
        } = &mut record
        else {
            unreachable!()
        };
        let expected = match index {
            0 => {
                state.last_settlement_time = bad;
                ReloadError::InvalidTimestamp(bad)
            }
            1 => {
                state.deploy_time.ordinal = 0;
                ReloadError::InvalidTimestamp(state.deploy_time)
            }
            2 => {
                df[0].1.lct = Some(bad);
                ReloadError::InvalidTimestamp(bad)
            }
            3 => {
                state.disabled_state = 4;
                ReloadError::InvalidDisabledState(4)
            }
            4 => {
                backstop.push(backstop[0]);
                ReloadError::DuplicateBackstopUser([0x99; 20])
            }
            _ => {
                df.push(df[0]);
                ReloadError::DuplicateFeeAsset(49)
            }
        };
        assert_eq!(DexMetadata::try_from(record).unwrap_err(), expected);
    }
    let mut record = read_dex_metadata(&input("main-array4")).result.unwrap();
    let MetadataRead::Main {
        reset_recent_oi_bucket_guard,
        ..
    } = &mut record
    else {
        unreachable!()
    };
    reset_recent_oi_bucket_guard.bucket_millis = 0;
    assert_eq!(
        DexMetadata::try_from(record).unwrap_err(),
        ReloadError::ZeroBucketMillis
    );
}

#[test]
fn registry_retains_neighbor_and_approval_state_across_disable_and_reload() {
    let mut reg = DexRegistry::new();
    let main = input("writer-map-main");
    let neighbor = input("writer-map-hip3-111");
    reg.register_main(decode_exact(&main).unwrap(), 10).unwrap();
    reg.register_hip3(decode_exact(&neighbor).unwrap(), 11)
        .unwrap();

    let MetadataRead::Hip3 {
        mut schema,
        limits,
        state,
        ..
    } = read_dex_metadata(&neighbor).result.unwrap()
    else {
        unreachable!()
    };
    schema.name = "abc".into();
    let mut expected = created_hip3_metadata(schema, limits, state.deploy_time, 1);
    let live = DexMetadata::try_from(expected.clone()).unwrap();
    let index = reg.register_hip3(live, 12).unwrap();
    assert_eq!(index, Pdi(2));
    assert_eq!(reg.pdi_by_name("abc"), Some(index));
    assert_eq!(
        reg.set_disabled_state(index, &[0x22; 20], DisabledState::UserDisabled, false),
        Err(RegistryError::UnauthorizedDeployer)
    );
    assert_eq!(
        reg.set_disabled_state(index, &[0x11; 20], DisabledState::UserDisabled, false),
        Ok(DisabledState::Na)
    );
    let MetadataRead::Hip3 { state, ss, .. } = &mut expected else {
        unreachable!()
    };
    state.disabled_state = 1;
    assert_eq!(*ss, Some(Default::default()));
    let before = save(&reg.get(index).unwrap().metadata);
    compare(
        expected,
        read_dex_metadata(&before).result.unwrap(),
        "disabled",
    );

    // Evaluate the complete record before replacing a live row.
    let mut replace = |bytes: &[u8]| -> Result<(), ReloadError> {
        let next = decode_exact(bytes)?;
        reg.get_mut(index).unwrap().metadata = next;
        Ok(())
    };
    replace(&before).unwrap();
    for (case, consumed, message) in [
        ("hip3-type-schema-map0-map", 29, "missing field `name`"),
        ("hip3-map-duplicate-schema", 258, "duplicate field `schema`"),
    ] {
        assert_eq!(
            replace(&input(case)),
            Err(ReloadError::Read {
                error: ReadError::Syntax(message.into()),
                consumed
            })
        );
    }
    assert_eq!(save(&reg.get(index).unwrap().metadata), before);
    assert_eq!(save(&reg.get(Pdi(1)).unwrap().metadata), neighbor);
    assert_eq!(save(&reg.get(Pdi::MAIN).unwrap().metadata), main);
    assert_eq!(
        reg.iter()
            .map(|slot| slot.clearinghouse)
            .collect::<Vec<_>>(),
        [10, 11, 12]
    );
}

#[test]
fn schema_invalid_utf8_in_an_address_is_an_error_but_unknown_keys_are_skipped() {
    assert_eq!(
        decode_exact(&input("um-sch-addr-badutf8")).unwrap_err(),
        ReloadError::Read {
            error: ReadError::Utf8 {
                valid_up_to: 0,
                error_len: Some(1)
            },
            consumed: 30,
        }
    );
    let DexMetadata::Hip3 { schema, .. } =
        decode_exact(&input("um-schema-map-badutf8-key")).unwrap()
    else {
        unreachable!()
    };
    assert_eq!(schema.name, "a");
    assert_eq!(schema.full_name, "b");
    assert_eq!(schema.deployer, [1; 20]);
}

#[test]
fn main_keeps_signed_recent_oi_and_full_width_caps() {
    let mut row = decode_exact(&input("um-ntli-i64-min")).unwrap();
    let DexMetadata::Main {
        asset_to_recent_oi,
        override_max_oi_per_second,
        reset_recent_oi_bucket_guard,
        assets_at_open_interest_cap,
    } = &mut row
    else {
        unreachable!()
    };
    assert_eq!(asset_to_recent_oi, &[(3, i64::MIN)]);
    override_max_oi_per_second.push((u64::MAX, u64::MAX));
    assets_at_open_interest_cap.insert(u64::MAX);
    reset_recent_oi_bucket_guard.bucket_millis = u64::MAX;
    let bytes = save(&row);
    assert_eq!(save(&decode_exact(&bytes).unwrap()), bytes);
}
