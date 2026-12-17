include!("../../../../src/dex-registry/tests/registration_pair.rs");
#[allow(dead_code)]
mod helpers {
    include!("../asset-text/check.rs");
    pub fn decimal(t: &str) -> Option<[u8; 16]> {
        exact(t)
    }
    pub fn float(bits: u64) -> Option<[u8; 16]> {
        binary(bits)
    }
}

#[test]
fn full_request() {
    use dex_registry::registry::{
        admission::{Admission, AssetRequest, RegistrationFailure::Metadata},
        asset::{AssetFailure, AssetMetadata, AssetRecord},
        oracle::{AppendError, Clearinghouse},
    };
    let state = |pdi, records| Clearinghouse {
        metadata: AssetMetadata { pdi, records },
        oracle: vec![],
        tracked: Some(Default::default()),
        overrides: Some(Default::default()),
    };
    let ts = Timestamp {
        date: Date::new(2026, 104).unwrap(),
        time: Time::new(0, 0).unwrap(),
    };
    let mut counts = [0, 0];
    let mut rows = Vec::new();
    for line in include_str!("../../l1-shared-decimal-amount-scaler-115/scaler_cases.tsv")
        .lines()
        .skip(1)
    {
        let f: Vec<_> = line.split('\t').collect();
        let digits: u8 = f[6].parse().unwrap();
        if f[5] != "2" || digits > 6 {
            continue;
        }
        let flags = u32::from_str_radix(&f[1][2..], 16).unwrap();
        let limb = |i: usize| f[i].parse::<u128>().unwrap();
        let n = (limb(2) << 64) | (limb(4) << 32) | limb(3);
        let scale = ((flags >> 16) & 255) as usize;
        let mut t = format!("{n:0width$}", width = scale + 1);
        if scale > 0 {
            t.insert(t.len() - scale, '.');
        }
        if flags >> 31 != 0 {
            t.insert(0, '-');
        }
        rows.push((t, 6 - digits, f[8].parse::<u64>().ok().filter(|&n| n > 0)));
    }
    assert_eq!(rows.len(), 250);
    rows.push(("4.25e-1".into(), 4, Some(42)));
    rows.push(("4.35e-1".into(), 4, Some(44)));
    for (i, (value, decimals, amount)) in rows.iter().enumerate() {
        let record = AssetRecord {
            name: b"xyz:X".to_vec(),
            key: 3,
            flag: 1,
            decimals: *decimals,
        };
        let mut reg = DexRegistry::new();
        let main_id = i % 7;
        let mut names = vec![
            AssetRecord {
                name: b"Y".to_vec(),
                ..record.clone()
            };
            main_id
        ];
        names.push(AssetRecord {
            name: b"X".to_vec(),
            ..record.clone()
        });
        reg.register_main(
            DexMetadata::Main {
                asset_to_recent_oi: vec![],
                override_max_oi_per_second: vec![],
                reset_recent_oi_bucket_guard: Default::default(),
                assets_at_open_interest_cap: Default::default(),
            },
            state(Pdi::MAIN, names),
        )
        .unwrap();
        let route = reg.route_asset_registration("xyz", 0, &[17; 20]).unwrap();
        let request = AssetRequest {
            rules: Admission {
                prefix: "xyz",
                kind: 0,
                require_flag: true,
            },
            record: &record,
            value,
            stamp: [7; 12],
        };
        let mut step = request.step(|_| panic!(), helpers::decimal, helpers::float);
        let result = reg.register_after_stake(
            &route,
            "xyz",
            inputs,
            |p, _, _| (p, pair(ts, state(p, vec![]))),
            &mut step,
        );
        if let Some(v) = *amount {
            assert_eq!(result, Ok(Pdi(1)));
            let slot = reg.get(Pdi(1)).unwrap();
            let s = &slot.clearinghouse;
            assert_eq!(s.metadata.records, [record.clone()]);
            assert_eq!(s.overrides.as_ref().unwrap()[&10000], main_id as u64);
            assert!(s.tracked.as_ref().unwrap().contains(&10000));
            for lane in &s.oracle[0] {
                assert_eq!(lane.values, [v, v]);
            }
            let e = slot.asset_entries[0];
            assert_eq!((e.word_108, e.word_110, e.word_118), (v, 10000, 0));
            counts[0] += 1;
        } else {
            assert_eq!(
                result,
                Err(RegistrationError::Asset(AppendError::Rejected(Metadata(
                    AssetFailure::RolledBack
                ))))
            );
            assert_eq!(reg.len(), 1);
            counts[1] += 1;
        }
        println!("case {i} {main_id} {value} {decimals} {amount:?} {result:?}");
    }
    assert_eq!(counts, [160, 92]);
}
