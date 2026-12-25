//! Replays the node #115 rmp-serde `MainOrHip3` reader `0x17b9270` (with the
//! `Hip3` visitor `0x1c31270` and the `Main` visitor `0x1a568d0`) against
//! `metadata_reader::read_dex_metadata`.
//!
//! Every row of `oracle.tsv` was produced by running the reader and all the
//! functions it reaches from the pinned binary in the offline interpreter
//! (packet `research/work-items/RE-007-i3920-dex-metadata-reader`): the input,
//! the bytes it consumed and the decoded record or error.

use std::collections::{BTreeMap, BTreeSet};

use dex_registry::{
    date_time_display::{Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    format_address_hex,
    metadata_reader::{read_dex_metadata, MetadataRead, Stamp},
    msgpack,
    schema::{
        DexMetadata, Hip3ApprovedUserState, Hip3Limits, Hip3Schema, Hip3StarState, Hip3State,
        RecentOiBucketGuard, WireMode,
    },
    schema_reader::ReadError,
    sub_deployers::SubDeployers,
};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-007-i3920-dex-metadata-reader/oracle.tsv");
const ROWS: usize = 2207;

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn addr(a: &[u8; 20]) -> String {
    format_address_hex(a)[2..].to_string()
}

fn join<T>(items: impl IntoIterator<Item = T>, f: impl Fn(T) -> String, sep: &str) -> String {
    items.into_iter().map(f).collect::<Vec<_>>().join(sep)
}

fn stamp(s: &Stamp) -> String {
    format!("{}.{}.{}.{}", s.year, s.ordinal, s.secs, s.nanos)
}

fn schema(s: &Hip3Schema) -> String {
    let opt = |a: &Option<[u8; 20]>| a.as_ref().map_or("-".to_string(), addr);
    let sub = join(
        &s.sub_deployers.permissions,
        |(action, set)| format!("{}:{}", *action as u8, join(set, addr, "+")),
        ";",
    );
    format!(
        "{},{},{},{},{},{},{}",
        lower(s.name.as_bytes()),
        lower(s.full_name.as_bytes()),
        addr(&s.deployer),
        opt(&s.oracle_updater),
        opt(&s.fee_recipient),
        join(&s.asset_to_oi_cap, |(k, v)| format!("{k}:{v}"), ";"),
        sub
    )
}

fn render_ok(r: &MetadataRead) -> String {
    match r {
        MetadataRead::Main {
            asset_to_recent_oi,
            override_max_oi_per_second,
            reset_recent_oi_bucket_guard: g,
            assets_at_open_interest_cap,
        } => format!(
            "main recent={} override={} guard={},{} set={}",
            join(asset_to_recent_oi, |(k, v)| format!("{k}:{v}"), ";"),
            join(override_max_oi_per_second, |(k, v)| format!("{k}:{v}"), ";"),
            g.last_bucket,
            g.bucket_millis,
            join(assets_at_open_interest_cap, |k| k.to_string(), ",")
        ),
        MetadataRead::Hip3 {
            limits: l,
            schema: s,
            state: st,
            backstop,
            ss,
            df,
        } => {
            let ss = match ss {
                None => "-".to_string(),
                Some(ss) => format!(
                    "{}|{}",
                    join(
                        &ss.approved,
                        |(a, f)| format!(
                            "{}:{}",
                            addr(a),
                            f.map_or("-".to_string(), |f| format!("{}{}", f.r as u8, f.b as u8))
                        ),
                        ";"
                    ),
                    join(&ss.mes, |(k, v)| format!("{k}:{v}"), ";")
                ),
            };
            format!(
                "hip3 limits={},{},{},{},{},{} schema={} state={},{},{},{},{} bs={} ss={} df={}",
                l.total_oi_cap2,
                l.oi_sz_cap_per_perp,
                l.max_transfer_ntl2,
                l.max_under_initial_margin_transfer_ntl2,
                l.daily_px_range,
                l.max_n_users_with_positions,
                schema(s),
                stamp(&st.last_settlement_time),
                stamp(&st.deploy_time),
                st.n_reserve_deployments_used,
                st.disabled_state,
                st.m as u8,
                join(backstop, |(a, v)| format!("{}:{v}", addr(a)), ";"),
                ss,
                join(
                    df,
                    |(k, f)| format!(
                        "{k}:{:016x}/{}/{}",
                        f.fs.to_bits(),
                        f.gm as u8,
                        f.lct.as_ref().map_or("-".to_string(), stamp)
                    ),
                    ";"
                )
            )
        }
    }
}

fn render(result: &Result<MetadataRead, ReadError>) -> String {
    const EOF: &str = "io kind=37";
    const FILL: &str = "failed to fill whole buffer";
    match result {
        Ok(r) => render_ok(r),
        Err(ReadError::InvalidMarkerRead) => format!("err0 {EOF} {FILL}"),
        Err(ReadError::InvalidDataRead { message: true }) => format!("err1 {EOF} {FILL}"),
        Err(ReadError::InvalidDataRead { message: false }) => format!("err1 {EOF}"),
        Err(ReadError::TypeMismatch { marker, len }) => match len {
            Some(n) => format!("err2 marker={marker:02x} n={n}"),
            None => format!("err2 marker={marker:02x}"),
        },
        Err(ReadError::LengthMismatch(n)) => format!("err4 {n}"),
        Err(ReadError::Syntax(text)) => format!("err6 {text}"),
        Err(ReadError::Utf8 {
            valid_up_to,
            error_len,
        }) => format!(
            "err7 valid_up_to={valid_up_to} error_len={}",
            error_len.map_or("-".to_string(), |n| n.to_string())
        ),
        Err(ReadError::Unmodeled(what)) => format!("unmodeled {what}"),
    }
}

fn rows() -> Vec<(&'static str, Vec<u8>, usize, &'static str)> {
    ORACLE
        .lines()
        .skip(1)
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 4, "{line}");
            (f[0], hex(f[1]), f[2].parse().unwrap(), f[3])
        })
        .collect()
}

fn row(name: &str) -> (Vec<u8>, &'static str) {
    let (_, input, _, result) = rows().into_iter().find(|r| r.0 == name).expect(name);
    (input, result)
}

#[test]
fn every_oracle_row_replays() {
    let rows = rows();
    assert_eq!(rows.len(), ROWS);
    let mut failures = Vec::new();
    for (name, input, consumed, expected) in &rows {
        let got = read_dex_metadata(input);
        let text = render(&got.result);
        if got.consumed != *consumed || text != *expected {
            failures.push(format!(
                "{name}: consumed {} vs {consumed}\n  got  {text}\n  want {expected}",
                got.consumed
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} rows differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

// -- writer layouts ----------------------------------------------------------

fn ts(year: i32, ordinal: u16, secs: u32, nanos: u32) -> Timestamp {
    Timestamp {
        date: Date::new(year, ordinal).unwrap(),
        time: Time::new(secs, nanos).unwrap(),
    }
}

fn key(out: &mut Vec<u8>, mode: WireMode, name: &str) {
    if mode == WireMode::Map {
        msgpack::write_str(out, name.as_bytes());
    }
}

fn header(out: &mut Vec<u8>, mode: WireMode, n: usize) {
    out.push(if mode == WireMode::Map { 0x80 } else { 0x90 } | n as u8);
}

/// Backstop and `df` payloads are constructed here (their writers are not
/// in this crate); `ss` and every other record come from the crate encoders.
fn backstop(mode: WireMode) -> Vec<u8> {
    let mut out = Vec::new();
    header(&mut out, mode, 1);
    key(&mut out, mode, "user_to_deposit");
    msgpack::write_array_len(&mut out, 2);
    for (a, v) in [(0x99u8, 0x55u64), (0x98, 0x56)] {
        msgpack::write_array_len(&mut out, 2);
        msgpack::write_str(&mut out, format_address_hex(&[a; 20]).as_bytes());
        msgpack::write_u64(&mut out, v);
    }
    out
}

fn fee_states(mode: WireMode) -> Vec<u8> {
    let mut out = Vec::new();
    msgpack::write_array_len(&mut out, 2);
    for (k, fs, gm, lct) in [
        (0x31u64, 1.25f64, "enabled", true),
        (0x32, -2.5, "blocked", false),
    ] {
        msgpack::write_array_len(&mut out, 2);
        msgpack::write_u64(&mut out, k);
        header(&mut out, mode, 2);
        key(&mut out, mode, "df");
        header(&mut out, mode, 2);
        key(&mut out, mode, "fs");
        out.push(0xcb);
        out.extend_from_slice(&fs.to_bits().to_be_bytes());
        key(&mut out, mode, "gm");
        msgpack::write_str(&mut out, gm.as_bytes());
        key(&mut out, mode, "lct");
        if lct {
            msgpack::write_str(&mut out, b"2021-03-04T05:06:07");
        } else {
            out.push(0xc0);
        }
    }
    out
}

fn star(mode: WireMode, approved: &[(u8, Option<(bool, bool)>)], mes: &[(u64, u64)]) -> Vec<u8> {
    let ss = Hip3StarState {
        approved: approved
            .iter()
            .map(|&(a, f)| ([a; 20], f.map(|(r, b)| Hip3ApprovedUserState { r, b })))
            .collect(),
        mes: mes.iter().copied().collect(),
    };
    let mut out = Vec::new();
    ss.encode_msgpack(mode, &mut out);
    out
}

fn hip3(mode: WireMode, bs: bool, ss: Option<Vec<u8>>, df: bool, lst: Timestamp) -> Vec<u8> {
    let meta = DexMetadata::Hip3 {
        limits: Hip3Limits {
            total_oi_cap2: 0x11,
            oi_sz_cap_per_perp: 0x12,
            max_transfer_ntl2: 0x13,
            max_under_initial_margin_transfer_ntl2: 0x14,
            daily_px_range: std::num::NonZeroU64::new(0x15).unwrap(),
            max_n_users_with_positions: 0x16,
        },
        schema: Box::new(Hip3Schema {
            name: "xyz".into(),
            full_name: "XYZ dex".into(),
            deployer: [0x11; 20],
            oracle_updater: None,
            fee_recipient: Some([0x33; 20]),
            asset_to_oi_cap: BTreeMap::from([(1, 500)]),
            sub_deployers: SubDeployers::default(),
        }),
        state: Hip3State {
            last_settlement_time: lst,
            deploy_time: ts(2023, 221, 36672, 500_000_000),
            n_reserve_deployments_used: 0x77,
            disabled_state: DisabledState::UserDisabled,
            m: true,
        },
        backstop_liquidator_state: bs.then(|| backstop(mode)),
        ss,
        df: df.then(|| fee_states(mode)),
    };
    let mut out = Vec::new();
    meta.encode_msgpack(mode, &mut out);
    out
}

fn writer_rows() -> Vec<(String, Vec<u8>)> {
    let t1 = ts(2021, 63, 18367, 0);
    let mut out = Vec::new();
    for (tag, mode) in [("array", WireMode::Array), ("map", WireMode::Map)] {
        for combo in 0..8u8 {
            let ss = (combo & 2 != 0).then(|| {
                star(
                    mode,
                    &[(0x77, Some((true, false))), (0x76, None)],
                    &[(0x41, 0x42)],
                )
            });
            out.push((
                format!(
                    "writer-{tag}-hip3-{}{}{}",
                    combo >> 2,
                    combo >> 1 & 1,
                    combo & 1
                ),
                hip3(mode, combo & 4 != 0, ss, combo & 1 != 0, t1),
            ));
        }
        for r in [false, true] {
            for b in [false, true] {
                let flags = star(mode, &[(0x51, Some((r, b)))], &[]);
                let name = format!("{}{}", r as u8, b as u8);
                out.push((
                    format!("writer-{tag}-ss-flags-{name}"),
                    hip3(mode, false, Some(flags.clone()), false, t1),
                ));
                out.push((
                    format!("writer-{tag}-bs-ss-flags-{name}"),
                    hip3(mode, true, Some(flags), false, t1),
                ));
            }
        }
        out.push((
            format!("writer-{tag}-ss-as-nil"),
            hip3(
                mode,
                false,
                Some(star(mode, &[(0x51, None)], &[])),
                false,
                t1,
            ),
        ));
        let mes_only = star(mode, &[], &[(3, 4)]);
        out.push((
            format!("writer-{tag}-ss-mes-only"),
            hip3(mode, false, Some(mes_only.clone()), false, t1),
        ));
        out.push((
            format!("writer-{tag}-bs-ss-mes-only"),
            hip3(mode, true, Some(mes_only.clone()), false, t1),
        ));
        out.push((
            format!("writer-{tag}-ss-empty"),
            hip3(mode, false, Some(star(mode, &[], &[])), false, t1),
        ));
        out.push((
            format!("writer-{tag}-ss-df"),
            hip3(mode, false, Some(mes_only), true, t1),
        ));
        for (name, t) in [
            ("leap", ts(2024, 182, 86399, 1_000_000_000)),
            ("year10000", ts(10000, 1, 0, 0)),
            ("micro", ts(2024, 1, 0, 1000)),
            ("milli", ts(2024, 1, 0, 250_000_000)),
        ] {
            out.push((
                format!("writer-{tag}-time-{name}"),
                hip3(mode, false, None, false, t),
            ));
        }
        let main = DexMetadata::Main {
            asset_to_recent_oi: vec![(3, -2), (4, 9)],
            override_max_oi_per_second: vec![(5, 6)],
            reset_recent_oi_bucket_guard: RecentOiBucketGuard {
                last_bucket: 1,
                bucket_millis: 2,
            },
            assets_at_open_interest_cap: BTreeSet::from([7, 8, 0x60]),
        };
        let mut bytes = Vec::new();
        main.encode_msgpack(mode, &mut bytes);
        out.push((format!("writer-{tag}-main"), bytes));
    }
    out
}

/// The crate encoders produce exactly the oracle's writer-layout inputs, so
/// the reload results below are the results for this crate's output.
#[test]
fn writer_rows_are_the_crate_encoder_output() {
    let writer = writer_rows();
    let oracle: Vec<_> = rows()
        .into_iter()
        .filter(|r| r.0.starts_with("writer-"))
        .collect();
    assert_eq!(writer.len(), oracle.len());
    for (name, bytes) in &writer {
        let (input, _) = row(name);
        assert_eq!(lower(bytes), lower(&input), "{name}");
    }
}

/// #115 reloads every map-layout record, but an array-layout `Hip3` record
/// loses position when the writer omits an empty backstop or an empty `ss`
/// sub-field, and an approved user with only `b` set comes back with only `r`.
#[test]
fn array_layout_does_not_round_trip() {
    let ok = |name: &str| !row(name).1.starts_with("err");
    for combo in ["000", "001", "010", "011", "100", "101", "110", "111"] {
        assert!(ok(&format!("writer-map-hip3-{combo}")), "{combo}");
    }
    let array_ok: Vec<&str> = ["000", "001", "010", "011", "100", "101", "110", "111"]
        .into_iter()
        .filter(|c| ok(&format!("writer-array-hip3-{c}")))
        .collect();
    // Without a backstop, a written `ss` or `df` lands in the backstop slot.
    assert_eq!(array_ok, ["000", "100", "110", "111"]);
    assert!(row("writer-array-bs-ss-flags-01").1.contains(":10|"));
    assert!(row("writer-map-bs-ss-flags-01").1.contains(":01|"));
    assert!(row("writer-array-bs-ss-mes-only")
        .1
        .starts_with("err6 invalid type: integer `3`"));
    // The model agrees on every writer row.
    for (name, bytes) in writer_rows() {
        assert_eq!(
            render(&read_dex_metadata(&bytes).result),
            row(&name).1,
            "{name}"
        );
    }
}

#[test]
fn oracle_covers_each_rule() {
    let rows = rows();
    let has = |name: &str, needle: &str| {
        rows.iter()
            .any(|(n, _, _, r)| *n == name && r.contains(needle))
    };
    assert!(has("envelope-map2", "err4 2"));
    assert!(has(
        "envelope-str-Hip3",
        "unit variant, expected struct variant"
    ));
    assert!(has("variant-int1", "hip3 "));
    assert!(has("variant-hip3", "unknown variant `hip3`"));
    assert!(has("hip3-array-len2", "invalid length 2"));
    assert!(has("hip3-array-len3", "hip3 "));
    assert!(has("hip3-array-len7", "err4 6"));
    assert!(has("hip3-map-missing-state", "missing field `state`"));
    assert!(has("hip3-map-missing-df", "hip3 "));
    assert!(has("hip3-map-duplicate-ss", "duplicate field `ss`"));
    assert!(has("limits-zero-daily", "expected a nonzero u64"));
    assert!(has("state-len1", "1970.1.0.0"));
    assert!(has("state-time-space", "input contains invalid characters"));
    assert!(has("state-M-label", "unknown variant `M`"));
    assert!(has("backstop-dup-user", "duplicate key"));
    assert!(has("df-map", "expected a sequenced map"));
    assert!(has("main-empty", "expected a nonzero u64"));
    assert!(has("truncated-hip3-0", "err0"));
    // Newly grounded #115 branches (formerly ReadError::Unmodeled).
    assert!(has(
        "um-env-bare-u1",
        "unit variant, expected struct variant"
    ));
    assert!(has("um-env-reserved", "err2 marker=c1"));
    assert!(has(
        "um-var-map0",
        "invalid type: map, expected variant identifier"
    ));
    assert!(has(
        "um-hip3-key-i8-0",
        "invalid type: integer `0`, expected field identifier"
    ));
    assert!(has("um-skip-ext32", "hip3 "));
    assert!(has("um-limits-bin6-ok", "limits=1,2,3,4,5,6 "));
    assert!(has("um-limits-bin7", "limits=1,2,3,4,5,6 "));
    assert!(has("um-limits-bin5-zero-daily", "expected a nonzero u64"));
    assert!(has(
        "um-schema-bin0",
        "invalid length 0, expected struct Hip3Schema with 7 elements"
    ));
    assert!(has("um-approved-bin0", ":00|"));
    assert!(has("um-approved-bin1", "expected a boolean"));
    assert!(has("um-feestate-bin1", "expected struct Hip3DeployerFee"));
    assert!(has("um-fee-bin2-ok", "expected enum GrowthMode"));
    assert!(has("um-guard-bin2-ok", "guard=1,2 "));
    assert!(has("um-guard-bin3", "guard=1,2 "));
    assert!(has("um-oiset-bin0", "set="));
    assert!(has("um-oiset-bin1", "expected tuple struct Perp"));
    assert!(has(
        "um-ntli-u64-i64maxp1",
        "invalid value 9223372036854775808 for NtliPriv when visiting u64"
    ));
    assert!(has("um-ntli-arr2-junk", "recent=3:42 "));
    assert!(has("um-ntli-arr3", "err4 2"));
    assert!(has("um-override-val-arr1", "override=5:6 "));
    assert!(has("um-f64-u64-max", "df=1:43f0000000000000/0/-"));
    assert!(has("um-bool-str", "err2 marker=a0 n=4"));
    assert!(has("um-enum-map1-val-u5", "err2 marker=00"));
    assert!(has("um-enum-map1-val-neg2", "err2 marker=e0"));
    assert!(has("um-time-badutf8", "err7 valid_up_to=0 error_len=1"));
    assert!(has("um-bs-pm-bin0", "bs= "));
    assert!(has("um-bs-elem-bin1", "expected tuple struct User"));
    assert!(has("um-ntl-arr2-deep", "01:42 "));
    assert!(has("um-ntl-arr3", "err4 2"));
    assert!(has("um-sch-act-u15", "unit variant, expected newtype variant"));
    assert!(has("um-sch-act-map1-star-idx15", ",5:"));
    assert!(has(
        "um-addr-ext-dep-fixext1-pos",
        "invalid type: byte array, expected u8"
    ));
    assert!(has(
        "um-addr-ext-dep-fixext1-neg",
        "invalid value: integer `-1`, expected u8"
    ));
    assert!(has(
        "um-addr-ext-dep-fixext1-trunc-ty",
        "err1 io kind=37 failed to fill whole buffer"
    ));
    assert!(has("um-addr-ext-dep-ext8-trunc-data", "err1 io kind=37"));
    assert!(has(
        "um-addr-ext-bs-key-fixext1-pos",
        "invalid type: byte array, expected u8"
    ));
    assert!(has(
        "um-addr-ext-ss-key-fixext1-neg",
        "invalid value: integer `-1`, expected u8"
    ));
    assert!(has(
        "um-float-fmt-1e23",
        "floating point `100000000000000000000000.0`"
    ));
    assert!(has(
        "um-float-fmt-1e30",
        "floating point `1000000000000000000000000000000.0`"
    ));
}

/// Altered models must disagree with the binary on at least one row each.
#[test]
fn altered_models_are_rejected() {
    let rows = rows();
    let differs = |name: &str, predicted: &str| {
        let (_, _, _, expected) = rows.iter().find(|r| r.0 == name).expect(name);
        !expected.starts_with(predicted)
    };
    // All six Hip3 fields required in an array.
    assert!(differs("hip3-array-len3", "err6 invalid length 3"));
    // `deploy_time` required like `last_settlement_time`.
    assert!(differs(
        "state-map-missing-deploy_time",
        "err6 missing field `deploy_time`"
    ));
    // A space accepted between date and time.
    assert!(differs("state-time-space", "hip3 "));
    // `df` accepted in map form like an `L1Map`.
    assert!(differs("df-map", "hip3 "));
    // The backstop pair map sorted by address like an `L1Map`.
    assert!(differs("backstop-order", "hip3 limits=17,18,19,20,21,22 schema=78797a,58595a20646578,1111111111111111111111111111111111111111,2222222222222222222222222222222222222222,3333333333333333333333333333333333333333,1:500;7:1099511627776,8:4444444444444444444444444444444444444444 state=2021.63.18367.0,2023.221.36672.500000000,119,1,1 bs=0101"));
    // Envelope maps of any length read by their first entry.
    assert!(differs("envelope-map16-2", "hip3 "));
    // Main's bucket guard taking zero milliseconds.
    assert!(differs("main-empty", "main "));
    // Limits/guard `BytesSeq` rejecting trailing bytes with LengthMismatch.
    assert!(differs("um-limits-bin7", "err4 6"));
    assert!(differs("um-guard-bin3", "err4 2"));
    // Main `override_max_oi_per_second` using plain `u64` instead of `NtlPriv`.
    assert!(differs("um-override-val-arr1", "err2 "));
    // Signed field index accepted as a struct map key.
    assert!(differs("um-hip3-key-i8-0", "hip3 "));
    // Invalid UTF-8 `Str` treated as byte array instead of `ReadError::Utf8`.
    assert!(differs("um-time-badutf8", "err6 "));
    // `User`/`Address` rejecting `Ext` as `newtype struct` instead of entering `(i8, &[u8])`.
    assert!(differs(
        "um-addr-ext-dep-fixext1-pos",
        "err6 invalid type: newtype struct"
    ));
    // Binary-expansion `{v:.1}` formatting for large integral floats (`1e23`).
    assert!(differs(
        "um-float-fmt-1e23",
        "err6 invalid type: floating point `99999999999999991611392.0`"
    ));
}
