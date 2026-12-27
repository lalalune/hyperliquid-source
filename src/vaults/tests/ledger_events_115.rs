//! Replays `research/work-items/RE-010-node115-vault-ledger-events/records.json`: the sink calls
//! that node #115's vault body A (`0x5594f60`) made in real-byte runs, the rows `0x51fb310` /
//! `0x51ca4e0` built from them, and the LedgerDelta serializer's field offsets. Also replays
//! `RE-010-node115-vault-create-ledger-event/records.json`: the `vaultCreate` the three create bodies
//! build on both fee tails, the flag test that picks the tail (its instruction and its real-byte runs for all
//! 256 byte values), `Vault::new`'s Ok tail, and the flag's domain on #115 ({0} on every entry, so only the
//! 10000.0 tail is reachable; the 256-value tests are body-level properties).

use std::collections::{BTreeMap, BTreeSet};

use vaults::deposit::{MoveOutcome, MoveRequest};
use vaults::ledger_events::*;
use vaults::split::{SplitOutcome, SplitReceipt};
use vaults::Address;

const RECORDS: &str =
    include_str!("../../../research/work-items/RE-010-node115-vault-ledger-events/records.json");
const CREATE_RECORDS: &str = include_str!(
    "../../../research/work-items/RE-010-node115-vault-create-ledger-event/records.json"
);

// ------------------------------------------------------------------ a minimal JSON reader
#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

struct Reader<'a> {
    s: &'a [u8],
    i: usize,
}

impl Reader<'_> {
    fn skip(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) {
        self.skip();
        assert_eq!(self.s[self.i] as char, c as char, "at byte {}", self.i);
        self.i += 1;
    }

    fn string(&mut self) -> String {
        self.eat(b'"');
        let mut out = String::new();
        loop {
            let c = self.s[self.i];
            self.i += 1;
            match c {
                b'"' => return out,
                b'\\' => {
                    let e = self.s[self.i];
                    self.i += 1;
                    out.push(match e {
                        b'n' => '\n',
                        b't' => '\t',
                        b'r' => '\r',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'u' => {
                            let hex = std::str::from_utf8(&self.s[self.i..self.i + 4]).unwrap();
                            self.i += 4;
                            char::from_u32(u32::from_str_radix(hex, 16).unwrap()).unwrap()
                        }
                        other => other as char,
                    });
                }
                _ => {
                    let start = self.i - 1;
                    let mut end = self.i;
                    while end < self.s.len() && self.s[end] & 0xc0 == 0x80 {
                        end += 1;
                    }
                    out.push_str(std::str::from_utf8(&self.s[start..end]).unwrap());
                    self.i = end;
                }
            }
        }
    }

    fn value(&mut self) -> Json {
        self.skip();
        match self.s[self.i] {
            b'{' => {
                self.i += 1;
                let mut map = BTreeMap::new();
                self.skip();
                if self.s[self.i] == b'}' {
                    self.i += 1;
                    return Json::Obj(map);
                }
                loop {
                    let key = self.string();
                    self.eat(b':');
                    map.insert(key, self.value());
                    self.skip();
                    self.i += 1;
                    if self.s[self.i - 1] == b'}' {
                        return Json::Obj(map);
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut items = Vec::new();
                self.skip();
                if self.s[self.i] == b']' {
                    self.i += 1;
                    return Json::Arr(items);
                }
                loop {
                    items.push(self.value());
                    self.skip();
                    self.i += 1;
                    if self.s[self.i - 1] == b']' {
                        return Json::Arr(items);
                    }
                }
            }
            b'"' => Json::Str(self.string()),
            b't' => {
                self.i += 4;
                Json::Bool(true)
            }
            b'f' => {
                self.i += 5;
                Json::Bool(false)
            }
            b'n' => {
                self.i += 4;
                Json::Null
            }
            _ => {
                let start = self.i;
                while self.i < self.s.len() && b"+-0123456789.eE".contains(&self.s[self.i]) {
                    self.i += 1;
                }
                Json::Num(String::from_utf8(self.s[start..self.i].to_vec()).unwrap())
            }
        }
    }
}

impl Json {
    fn parse(text: &str) -> Json {
        let mut r = Reader {
            s: text.as_bytes(),
            i: 0,
        };
        let v = r.value();
        r.skip();
        assert_eq!(r.i, text.len(), "trailing data");
        v
    }
    fn at(&self, key: &str) -> &Json {
        match self {
            Json::Obj(m) => m.get(key).unwrap_or_else(|| panic!("missing {key}")),
            _ => panic!("not an object for {key}"),
        }
    }
    fn arr(&self) -> &[Json] {
        match self {
            Json::Arr(v) => v,
            other => panic!("not an array: {other:?}"),
        }
    }
    fn str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("not a string: {other:?}"),
        }
    }
    fn uint(&self) -> u64 {
        match self {
            Json::Num(n) => n.parse().unwrap(),
            Json::Str(s) => u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap(),
            other => panic!("not a number: {other:?}"),
        }
    }
}

fn hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn arr<const N: usize>(text: &str) -> [u8; N] {
    hex(text).try_into().unwrap()
}

fn records() -> Json {
    Json::parse(RECORDS)
}

// ------------------------------------------------------------------ the verify.py fixture
fn span(first: u8) -> Address {
    core::array::from_fn(|i| first + i as u8)
}

fn user() -> Address {
    span(0x11)
}

fn vault() -> Address {
    span(0x41)
}

fn leader() -> Address {
    span(0x71)
}

const TIME: &str = "0123456789abcdef1a2b3c4d";
const MODE: u8 = 2; // byte at state +0x170a in the fixture

fn sink_call(row: &Json) -> SinkCall {
    let users = row.at("users");
    let keys: Vec<Address> = users
        .at("keys")
        .arr()
        .iter()
        .map(|k| arr(k.str()))
        .collect();
    assert_eq!(
        users.at("cap").uint(),
        keys.len() as u64,
        "A allocates exactly len keys"
    );
    assert_eq!(users.at("len").uint(), keys.len() as u64);
    assert_eq!(row.at("receiver").str(), "0x7c0");
    SinkCall {
        site: row.at("site").uint(),
        row: LedgerRow {
            users: keys,
            delta: arr(row.at("delta").str()),
            hash: arr(row.at("hash").str()),
            time: arr(row.at("time").str()),
        },
    }
}

fn sinks(case: &Json) -> Vec<SinkCall> {
    case.at("sinks").arr().iter().map(sink_call).collect()
}

/// The `0x421dc00` calls the run recorded, as `[rdi frame offset, sil, rdx, rcx, r8]`.
fn hash_calls(case: &Json) -> Vec<(u64, u8, u64, u64, u64)> {
    case.at("calls")
        .arr()
        .iter()
        .filter(|c| c.arr()[0].str() == "hash")
        .map(|c| {
            let c = c.arr();
            (
                c[1].uint(),
                c[2].uint() as u8,
                c[3].uint(),
                c[4].uint(),
                c[5].uint(),
            )
        })
        .collect()
}

/// `delta` with the bytes the event writes replaced by `event`'s image; the rest kept.
fn rewrite(delta: &[u8; DELTA_LEN], event: &LedgerDelta) -> [u8; DELTA_LEN] {
    let mut buf = *delta;
    buf[..event.written_len()].fill(0xee);
    event.write_image(&mut buf);
    buf
}

fn move_request() -> MoveRequest {
    MoveRequest {
        depositor: user(),
        leader: leader(),
        vault: vault(),
        raw_mode: 0,
        policy_byte: 0,
        bypass_leader_check: false,
        amount: 10_000_000_000,
        depositor_available: u64::MAX,
        child_vaults: Vec::new(),
        timestamp_aux: arr(TIME),
    }
}

fn receipt(commission: f64) -> SplitReceipt {
    // The split result verify.py feeds A (`split_result`): limit 5000, gap 12.5, units 4000.
    SplitReceipt {
        limit_usd: 5000.0,
        leader_commission_usd: commission,
        closing_gap_usd: 12.5,
        basis_units_usd: 4000.0,
        depositor_keep_usd: 4987.5 - commission,
        vault: vault(),
        depositor: user(),
        depositor_keep_raw: 4_987_500_000,
        leader_payout_raw: (commission * 1e6) as i64,
        leader_recipient: (commission > 0.0).then(leader),
        debit_spend: 0,
        apply_negative_delta: 0,
    }
}

// ------------------------------------------------------------------ tests
#[test]
fn context_hash_is_0x421dc00_of_word_28_then_word_08() {
    let doc = records();
    let rows = doc.at("inner_a");
    let calls = hash_calls(rows.at("deposit"));
    assert_eq!(calls.len(), 1);
    let (out, mode, a, b, c) = calls[0];
    assert_eq!((out, mode, c), (0x150, MODE, 0));
    assert_eq!(
        (a, b),
        (0x35be86638dd45dc4, 0x890014ba6959c492),
        "rdx = [state+0x28], rcx = [state+8]"
    );
    let real = sinks(rows.at("deposit"))[0].row.hash;
    // The real 0x421dc00 bytes produced `real`; RE-005's model must agree with a before b.
    assert_eq!(context_hash(1, MODE, a, b), real);
    assert_ne!(
        context_hash(1, MODE, b, a),
        real,
        "the value depends on the argument order"
    );
    assert_eq!(
        context_hash(1, MODE ^ 1, a, b),
        real,
        "mode 3 also takes the arithmetic branch here"
    );
    assert_eq!(context_hash(0, MODE, a, b), [0; 32]);
    assert_eq!(
        context_hash(2, MODE, a, b),
        [0; 32],
        "only a state dword of exactly 1 hashes"
    );
    // Withdrawal: the same registers into rsp+0x60 (leader event), then rsp+0x150.
    let w = hash_calls(rows.at("withdraw_commission"));
    assert_eq!(w, vec![(0x60, MODE, a, b, 0), (0x150, MODE, a, b, 0)]);
    assert!(hash_calls(rows.at("deposit_zero_hash")).is_empty());
    assert_eq!(sinks(rows.at("deposit_zero_hash"))[0].row.hash, [0; 32]);
}

/// Review finding 2: the fixture word above makes every mode arithmetic, and a state dword of 2 is
/// also rejected by a low-bit test. These runs put the real 0x421dc00 on its MessagePack branch
/// (Keccak of `[a, b, c]`, run from the real bytes) and the gate on dwords 3 and 0x101.
#[test]
fn context_hash_mode_and_gate_follow_the_real_bytes() {
    let doc = records();
    let rows = doc.at("inner_a");
    let b = 0x890014ba6959c492;
    let mut real = BTreeMap::new();
    for (name, a, mode) in [
        ("deposit_a_0x10000000_mode_0", 0x10000000, 0u8),
        ("deposit_a_0x10000000_mode_2", 0x10000000, 2),
        ("deposit_a_0x20000000_mode_2", 0x20000000, 2),
        ("deposit_a_0x20000000_mode_3", 0x20000000, 3),
    ] {
        let case = rows.at(name);
        assert_eq!(hash_calls(case), vec![(0x150, mode, a, b, 0)], "{name}");
        let got = sinks(case)[0].row.hash;
        assert_eq!(context_hash(1, mode, a, b), got, "{name}");
        real.insert(name, got);
    }
    // At a = 0x10000000 mode 0 is arithmetic and mode 2 MessagePack; at 0x20000000 mode 2 is
    // arithmetic and mode 3 MessagePack. The mode byte changes the bytes in both pairs.
    assert_ne!(
        real["deposit_a_0x10000000_mode_0"],
        real["deposit_a_0x10000000_mode_2"]
    );
    assert_ne!(
        real["deposit_a_0x20000000_mode_2"],
        real["deposit_a_0x20000000_mode_3"]
    );
    // The gate compares the whole dword with 1: 3 and 0x101 skip 0x421dc00 and pass zero bytes.
    for (name, tag) in [("deposit_state_3", 3u32), ("deposit_state_0x101", 0x101)] {
        let case = rows.at(name);
        assert!(hash_calls(case).is_empty(), "{name}");
        assert_eq!(sinks(case)[0].row.hash, [0; 32], "{name}");
        assert_eq!(
            context_hash(tag, MODE, 0x35be86638dd45dc4, b),
            [0; 32],
            "{name}"
        );
    }
}

#[test]
fn deposit_records_one_vault_deposit_for_depositor_and_vault() {
    let doc = records();
    let rows = doc.at("inner_a");
    for (name, tag) in [("deposit", 1), ("deposit_zero_hash", 0)] {
        let case = rows.at(name);
        assert_eq!(case.at("end").str(), "0x5595fd2");
        let real = sinks(case);
        assert_eq!(real.len(), 1, "{name}");
        let hash = context_hash(tag, MODE, 0x35be86638dd45dc4, 0x890014ba6959c492);
        // Byte level: A forwards the move core's whole result buffer.
        let modelled = deposit_sink_calls(&real[0].row.delta, user(), vault(), arr(TIME), hash);
        assert_eq!(modelled, real, "{name}");
        // Typed: the accepted move core result is a vaultDeposit of amount/1e6.
        let outcome = MoveOutcome::Accepted {
            amount_usd: 10_000.0,
            vault: vault(),
            vault_equity_before: 0,
            overflows: Vec::new(),
        };
        let events = deposit_events(&move_request(), &outcome);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].users, real[0].row.users);
        let delta = &real[0].row.delta;
        assert_eq!(events[0].delta.tag(), VAULT_DEPOSIT_TAG);
        assert_eq!(rewrite(delta, &events[0].delta), *delta, "{name} image");
        assert_eq!(LedgerDelta::from_image(delta), Some(events[0].delta));
    }
}

#[test]
fn deposit_err_records_nothing() {
    let doc = records();
    let case = doc.at("inner_a").at("deposit_err");
    assert_eq!(case.at("end").str(), "0x5596539");
    assert!(sinks(case).is_empty());
    let mut err = [0u8; DELTA_LEN];
    err[..8].copy_from_slice(&EMPTY_TAG.to_le_bytes());
    err[0x10..0x12].copy_from_slice(&0x2du16.to_le_bytes());
    assert!(deposit_sink_calls(&err, user(), vault(), arr(TIME), [0; 32]).is_empty());
    let rejected = MoveOutcome::Rejected { reason: 0x2d };
    assert!(deposit_events(&move_request(), &rejected).is_empty());
}

#[test]
fn withdrawal_records_the_leader_commission_before_the_withdrawal() {
    let doc = records();
    let rows = doc.at("inner_a");
    for (name, commission, tag) in [
        ("withdraw_commission", 12.5, 1),
        ("withdraw_no_commission", 0.0, 0),
    ] {
        let case = rows.at(name);
        assert_eq!(case.at("end").str(), "0x5595fd2");
        let real = sinks(case);
        let sites: Vec<u64> = real.iter().map(|c| c.site).collect();
        let expected_sites = if commission > 0.0 {
            vec![SITE_LEADER, SITE_SHARED]
        } else {
            vec![SITE_SHARED]
        };
        assert_eq!(sites, expected_sites, "{name}");
        // Byte level: rebuild A's 0x168-byte frame view from the recorded deltas.
        let withdraw = &real.last().unwrap().row.delta;
        let mut frame = [0x5au8; SPLIT_FRAME_LEN];
        frame[..DELTA_LEN].copy_from_slice(withdraw);
        if commission > 0.0 {
            frame[LEADER_OPTION_AT..].copy_from_slice(&real[0].row.delta);
        } else {
            frame[LEADER_OPTION_AT..LEADER_OPTION_AT + 8].copy_from_slice(&EMPTY_TAG.to_le_bytes());
        }
        let hash = context_hash(tag, MODE, 0x35be86638dd45dc4, 0x890014ba6959c492);
        let modelled = withdraw_sink_calls(&frame, user(), vault(), leader(), arr(TIME), hash);
        assert_eq!(modelled, real, "{name}");
        // Typed: the settled split's receipt gives the same events in the same order.
        let events = withdraw_events(&SplitOutcome::Settled(receipt(commission)));
        assert_eq!(events.len(), real.len(), "{name}");
        for (event, call) in events.iter().zip(&real) {
            assert_eq!(event.users, call.row.users, "{name}");
            assert_eq!(
                rewrite(&call.row.delta, &event.delta),
                call.row.delta,
                "{name}"
            );
            assert_eq!(LedgerDelta::from_image(&call.row.delta), Some(event.delta));
        }
    }
}

#[test]
fn empty_or_failed_split_records_nothing() {
    let doc = records();
    let case = doc.at("inner_a").at("withdraw_empty");
    assert_eq!(case.at("end").str(), "0x5596e22");
    assert!(sinks(case).is_empty());
    let mut frame = [0x5au8; SPLIT_FRAME_LEN];
    frame[..8].copy_from_slice(&EMPTY_TAG.to_le_bytes());
    assert!(withdraw_sink_calls(&frame, user(), vault(), leader(), arr(TIME), [0; 32]).is_empty());
    for outcome in [SplitOutcome::None, SplitOutcome::InsufficientLiquidBalance] {
        assert!(withdraw_events(&outcome).is_empty());
    }
}

#[test]
fn delta_offsets_are_the_serializers() {
    let doc = records();
    let variants = doc.at("ledger_delta_variants").arr();
    let by_index = |index: u64| {
        variants
            .iter()
            .find(|v| v.at("index").uint() == index)
            .unwrap()
    };
    let events = [
        LedgerDelta::VaultDeposit(VaultDeposit {
            usdc: 1.25,
            vault: vault(),
        }),
        LedgerDelta::VaultWithdraw(VaultWithdraw {
            requested_usd: 2.0,
            commission: 3.0,
            closing_cost: 4.0,
            basis: 5.0,
            net_withdrawn_usd: 6.0,
            vault: vault(),
            user: user(),
        }),
        LedgerDelta::VaultDistribution(VaultDistribution {
            usdc: 6.25,
            vault: vault(),
        }),
        LedgerDelta::VaultLeaderCommission(VaultLeaderCommission {
            usdc: 7.0,
            user: leader(),
        }),
    ];
    for event in events {
        let row = by_index(event.tag() ^ NICHE);
        assert_eq!(row.at("word").uint(), event.tag());
        assert_eq!(row.at("status").str(), "returned");
        let image = event.image();
        let mut fields = 0;
        for call in row.at("calls").arr() {
            let call = call.arr();
            let (kind, name) = (call[0].str(), call[1].str());
            if kind == "tag" || kind == "close" {
                continue;
            }
            let at = call[2].uint() as usize;
            let value: f64 =
                f64::from_bits(u64::from_le_bytes(image[at..at + 8].try_into().unwrap()));
            match (event, kind, name) {
                (LedgerDelta::VaultDeposit(d), "address", "vault") => {
                    assert_eq!(image[at..at + 20], d.vault)
                }
                (LedgerDelta::VaultDeposit(d), "f64", "usdc") => assert_eq!(value, d.usdc),
                (LedgerDelta::VaultDistribution(d), "address", "vault") => {
                    assert_eq!(image[at..at + 20], d.vault)
                }
                (LedgerDelta::VaultDistribution(d), "f64", "usdc") => assert_eq!(value, d.usdc),
                (LedgerDelta::VaultWithdraw(w), "address", "vault") => {
                    assert_eq!(image[at..at + 20], w.vault)
                }
                (LedgerDelta::VaultWithdraw(w), "address", "user") => {
                    assert_eq!(image[at..at + 20], w.user)
                }
                (LedgerDelta::VaultWithdraw(w), "f64", "requestedUsd") => {
                    assert_eq!(value, w.requested_usd)
                }
                (LedgerDelta::VaultWithdraw(w), "f64", "commission") => {
                    assert_eq!(value, w.commission)
                }
                (LedgerDelta::VaultWithdraw(w), "f64", "closingCost") => {
                    assert_eq!(value, w.closing_cost)
                }
                (LedgerDelta::VaultWithdraw(w), "f64", "basis") => assert_eq!(value, w.basis),
                (LedgerDelta::VaultWithdraw(w), "f64", "netWithdrawnUsd") => {
                    assert_eq!(value, w.net_withdrawn_usd)
                }
                (LedgerDelta::VaultLeaderCommission(l), "address", "user") => {
                    assert_eq!(image[at..at + 20], l.user)
                }
                (LedgerDelta::VaultLeaderCommission(l), "f64", "usdc") => assert_eq!(value, l.usdc),
                other => panic!("unexpected serializer field {other:?}"),
            }
            assert!(at < event.written_len());
            fields += 1;
        }
        assert_eq!(
            fields,
            if event.tag() == VAULT_WITHDRAW_TAG {
                7
            } else {
                2
            }
        );
        // Nothing past the written fields, and an unknown head is not read as these variants.
        assert!(image[event.written_len()..].iter().all(|&b| b == 0));
        let mut other = image;
        other[..8].copy_from_slice(&EMPTY_TAG.to_le_bytes());
        assert_eq!(LedgerDelta::from_image(&other), None);
    }
}

#[test]
fn sink_appends_rows_in_vector_mode_and_discards_without_a_recorder() {
    let doc = records();
    let sink = doc.at("sink");
    let now: [u8; 12] = arr("5f5e0ff1d2c3b4a596877869");
    for name in ["deposit", "leader", "withdraw"] {
        let entry = sink.at(name);
        let exp = entry.at("expected");
        let n = exp.at("users_words").arr()[0].uint() as usize;
        let users: Vec<Address> = match (name, n) {
            ("leader", 1) => vec![leader()],
            (_, 2) => vec![user(), vault()],
            other => panic!("{other:?}"),
        };
        let row = LedgerRow {
            users,
            delta: arr(exp.at("delta").str()),
            hash: arr(exp.at("hash").str()),
            time: arr(exp.at("time").str()),
        };
        for (kind, prior) in [("vec", 1usize), ("vec_full", 4)] {
            let case = entry.at(kind);
            let old = LedgerRow {
                users: Vec::new(),
                delta: [0; DELTA_LEN],
                hash: [0; 32],
                time: [0; 12],
            };
            let mut s = LedgerSink {
                recorder: Some(RecorderStore::Rows(vec![old; prior])),
                timed_length: 0,
            };
            let mut reads = 0;
            let outcome = s.record(row.clone(), || {
                reads += 1;
                now
            });
            assert_eq!(outcome, RecordOutcome::Appended(prior), "{name} {kind}");
            assert_eq!(reads, 1);
            assert_eq!(case.at("len").uint() as usize, prior + 1);
            let Some(RecorderStore::Rows(rows)) = &s.recorder else {
                unreachable!()
            };
            let image = rows[prior].image(case.at("keys").uint());
            assert_eq!(
                image.to_vec(),
                hex(case.at("record").str()),
                "{name} {kind} row image"
            );
            assert_eq!(case.at("old_kept"), &Json::Bool(true));
            assert_eq!(case.at("record_tail_untouched"), &Json::Bool(true));
        }
        if name != "deposit" {
            continue;
        }
        // None: nothing appended and no clock read.
        let none = entry.at("none");
        assert_eq!(none.at("len").uint(), 1);
        assert_eq!(none.at("record"), &Json::Null);
        assert!(none
            .at("log")
            .arr()
            .iter()
            .all(|c| c.arr()[0].str() != "clock"));
        let mut s = LedgerSink {
            recorder: None,
            timed_length: 0,
        };
        assert_eq!(
            s.record(row.clone(), || panic!("no clock read")),
            RecordOutcome::Discarded
        );
        // Mode 0: the writer receives `now` and the row.
        let m0 = entry.at("mode0").at("log").arr();
        let writer = m0
            .iter()
            .find(|c| c.arr()[0].str() == "mode0")
            .unwrap()
            .arr();
        assert_eq!(writer[1].str(), "0x798");
        let mut s = LedgerSink {
            recorder: Some(RecorderStore::Writer),
            timed_length: 0,
        };
        let RecordOutcome::Written {
            now: got,
            row: written,
        } = s.record(row.clone(), || now)
        else {
            panic!("mode 0 hands the row to its writer")
        };
        assert_eq!(got, arr::<12>(writer[2].str()));
        let keys = entry.at("mode0").at("keys").uint();
        assert_eq!(written.image(keys).to_vec(), hex(writer[3].str()));
        // Timed mode with a zero length: dropped after the clock read.
        let m2 = entry.at("mode2_unset").at("log").arr();
        let kinds: Vec<&str> = m2.iter().map(|c| c.arr()[0].str()).collect();
        assert_eq!(
            kinds,
            ["memcpy", "clock", "memcpy", "memcpy", "drop_record(tail)"]
        );
        let mut s = LedgerSink {
            recorder: Some(RecorderStore::Timed { variant: 2 }),
            timed_length: 0,
        };
        assert_eq!(
            s.record(row.clone(), || now),
            RecordOutcome::Dropped { now }
        );
        s.timed_length = 1;
        assert!(matches!(
            s.record(row.clone(), || now),
            RecordOutcome::Unmodelled { .. }
        ));
    }
}

#[test]
fn recorder_dispatch_index() {
    assert_eq!(RecorderStore::index_of_word(4), 1);
    assert_eq!(RecorderStore::index_of_word(i64::MAX as u64), 1);
    assert_eq!(RecorderStore::index_of_word(NICHE), 0);
    assert_eq!(RecorderStore::index_of_word(NICHE + 1), 1);
    assert_eq!(RecorderStore::index_of_word(NICHE + 2), 2);
}

// ------------------------------------------------------------------ vault creation
/// `CREATOR` in the create packet's verify.py: the frame key listed first in the users vector.
fn creator() -> Address {
    span(0x71)
}

/// State words of the create packet's fixture (`pattern("state-head")` at +0x28 and +8, mode byte 2).
const CREATE_A: u64 = 0x35be86638dd45dc4;
const CREATE_B: u64 = 0x890014ba6959c492;

fn create_doc() -> Json {
    Json::parse(CREATE_RECORDS)
}

fn byte_register(name: &str) -> bool {
    matches!(
        name,
        "al" | "bl" | "cl" | "dl" | "sil" | "dil" | "bpl" | "spl"
    ) || name
        .strip_prefix('r')
        .and_then(|r| r.strip_suffix('b'))
        .is_some_and(|n| n.parse::<u8>().is_ok())
}

/// The byte values whose real-byte run of `body`'s flag test reaches the flag-0 side (the 10000.0 tail).
///
/// Review finding (flag 2): the test reads the whole byte. `static.fee_branch` records the instruction
/// (`test r12b,r12b` in the inner bodies, `cmp byte [rsp+0x18],0` in the arm) and its `je` to the flag-0
/// side; `flag_test_runs` holds those two real instructions run for all 256 byte values.
fn flag_zero_side(doc: &Json, body: &str) -> BTreeSet<u8> {
    let branch = doc.at("static").at("fee_branch").at(body);
    let insn: Vec<&str> = branch.at("test_insn").arr().iter().map(Json::str).collect();
    let ops: Vec<&str> = insn[1].split(", ").collect();
    match insn[0] {
        // `test` of one byte register with itself: ZF only when all eight bits are 0.
        "test" => assert!(
            ops.len() == 2 && ops[0] == ops[1] && byte_register(ops[0]),
            "{body}: {insn:?}"
        ),
        // `cmp byte [m], 0`: ZF only when the byte is 0.
        "cmp" => assert!(
            ops.len() == 2 && ops[0].starts_with("byte ptr [") && ops[1] == "0",
            "{body}: {insn:?}"
        ),
        other => panic!("{body}: unexpected flag test {other}"),
    }
    let jcc = branch.at("jcc_insn").arr();
    assert_eq!(jcc[0].str(), "je", "{body}");
    assert_eq!(jcc[1].str(), branch.at("zero_side").str(), "{body}");
    let runs = doc.at("flag_test_runs").at(body);
    assert_eq!(
        runs.at("from").str(),
        branch.at("test").arr()[0].str(),
        "{body}"
    );
    assert_eq!(
        runs.at("zero_side").str(),
        branch.at("zero_side").str(),
        "{body}"
    );
    assert_eq!(
        runs.at("nonzero_side").str(),
        branch.at("nonzero_side").str(),
        "{body}"
    );
    assert_eq!(runs.at("values_run").uint(), 256, "{body}");
    let zero: BTreeSet<u8> = runs
        .at("zero_side_values")
        .arr()
        .iter()
        .map(|v| u8::try_from(v.uint()).unwrap())
        .collect();
    assert_eq!(
        runs.at("nonzero_side_count").uint(),
        256 - zero.len() as u64,
        "{body}"
    );
    zero
}

/// Body-level property: each body's code for all 256 flag values. Review correction 3 of the create
/// packet shows #115 only ever passes 0 (`static.flag_domain`), so the xorpd (fee 0.0) tail and every
/// value other than 0 cover an input domain #115 never supplies; see
/// `vault_create_flag_domain_is_zero_on_every_entry`.
#[test]
fn vault_create_images_match_both_fee_tails_of_all_three_bodies() {
    let doc = create_doc();
    let bodies = doc.at("bodies");
    let hash = context_hash(1, MODE, CREATE_A, CREATE_B);
    let mut runs = BTreeSet::new();
    for body in ["inner_a", "inner_b", "arm"] {
        let zero_side = flag_zero_side(&doc, body);
        // The review's values: 2 has bit 0 clear, 0x80 only the top bit set; neither is the flag-0 side.
        assert!(
            !zero_side.contains(&2) && !zero_side.contains(&0x80),
            "{body}"
        );
        // Every byte value takes the tail its flag-test run reached: "fee/" is the movsd [0x459380] tail
        // (flag-0 side), "" the xorpd tail.
        for flag in 0..=u8::MAX {
            let tail = if zero_side.contains(&flag) {
                "fee/"
            } else {
                ""
            };
            for amount in [0x2540be400u64, 0x8000000000000401] {
                let key = format!("{body}/{tail}{amount:#x}");
                let run = bodies.at(&key);
                let sinks = run.at("sinks").arr();
                assert_eq!(sinks.len(), 1, "{key}");
                let s = &sinks[0];
                let delta: [u8; DELTA_LEN] = arr(s.at("delta").str());
                let stale = hex(run.at("stale_tail").str());
                let mut buf = [0xee; DELTA_LEN];
                buf[0x2c..].copy_from_slice(&stale);
                let event = VaultCreate::from_frame(amount, flag, vault());
                assert_eq!(
                    event.fee,
                    if tail == "fee/" { 10_000.0 } else { 0.0 },
                    "{key} flag {flag:#x}"
                );
                let mut image = buf;
                LedgerDelta::VaultCreate(event).write_image(&mut image);
                assert_eq!(
                    image, delta,
                    "{key} flag {flag:#x}: head 2^63+3, usdc, fee, vault; tail kept"
                );
                assert_eq!(
                    LedgerDelta::from_image(&delta),
                    Some(LedgerDelta::VaultCreate(event)),
                    "{key}"
                );
                let keys: Vec<Address> = s
                    .at("users")
                    .at("keys")
                    .arr()
                    .iter()
                    .map(|k| arr(k.str()))
                    .collect();
                assert_eq!(keys, vec![creator(), vault()], "{key}");
                assert_eq!(s.at("time").str(), TIME, "{key}");
                assert_eq!(<[u8; 32]>::try_from(hex(s.at("hash").str())).unwrap(), hash);
                if body == "inner_a" {
                    assert_eq!(
                        (s.at("sink").str(), s.at("receiver").str()),
                        ("record", "0x7c0")
                    );
                    let calls =
                        create_sink_calls(&buf, creator(), vault(), amount, flag, arr(TIME), hash);
                    assert_eq!(calls.len(), 1);
                    assert_eq!(calls[0].site, SITE_CREATE);
                    assert_eq!(calls[0].row.users, vec![creator(), vault()]);
                    assert_eq!(calls[0].row.delta, delta, "{key} flag {flag:#x}");
                } else {
                    assert_eq!(
                        (s.at("sink").str(), s.at("receiver").str()),
                        ("discard", "0xb9b")
                    );
                }
                runs.insert(key);
            }
        }
    }
    // All 12 tail runs (3 bodies x 2 tails x 2 amounts) are reached by some flag value.
    assert_eq!(runs.len(), 12);
    // 2^63 + 1025 rounds once to 2^63 + 2048 before the division by 1e6.
    let big: [u8; DELTA_LEN] = arr(sinks_of(bodies.at("inner_a/0x8000000000000401"))[0]
        .at("delta")
        .str());
    assert_eq!(
        u64::from_le_bytes(big[8..16].try_into().unwrap()),
        0x42a0c6f7a0b5ed8e
    );
    assert_eq!(
        (0x8000000000000401u64 as f64 / 1e6).to_bits(),
        0x42a0c6f7a0b5ed8e
    );
    // The fee bits on the flag-0 tail.
    let fee: [u8; DELTA_LEN] = arr(sinks_of(bodies.at("arm/fee/0x2540be400"))[0]
        .at("delta")
        .str());
    assert_eq!(
        u64::from_le_bytes(fee[16..24].try_into().unwrap()),
        0x40c3880000000000
    );
    // State dword 0: no 0x421dc00 call, zero bytes.
    let zero = sinks_of(bodies.at("inner_a/state_tag_0"))[0]
        .at("hash")
        .str();
    assert_eq!(zero, "00".repeat(32));
    assert_eq!(context_hash(0, MODE, CREATE_A, CREATE_B), [0; 32]);
}

fn sinks_of(run: &Json) -> &[Json] {
    run.at("sinks").arr()
}

#[test]
fn vault_create_fields_are_at_the_serializer_offsets() {
    let doc = create_doc();
    let event = VaultCreate {
        usdc: 1.5,
        fee: 2.5,
        vault: span(0xa0),
    };
    let image = LedgerDelta::VaultCreate(event).image();
    assert_eq!(head(&image), 0x8000000000000003);
    assert_eq!(LedgerDelta::VaultCreate(event).written_len(), 0x2c);
    for (key, run) in match doc.at("bodies") {
        Json::Obj(m) => m,
        _ => unreachable!(),
    } {
        if key.ends_with("state_tag_0") {
            continue;
        }
        let rows = run.at("serializer").arr();
        let tag: Vec<&str> = rows[0].arr().iter().map(|v| v.str()).collect();
        assert_eq!(tag, ["tag", "type", "vaultCreate"], "{key}");
        for row in &rows[1..] {
            let row = row.arr();
            if row[0].str() == "close" {
                continue;
            }
            let at = row[2].uint() as usize;
            match (row[0].str(), row[1].str()) {
                ("address", "vault") => assert_eq!(&image[at..at + 20], &event.vault),
                ("f64", "usdc") => assert_eq!(image[at..at + 8], 1.5f64.to_le_bytes()),
                ("f64", "fee") => assert_eq!(image[at..at + 8], 2.5f64.to_le_bytes()),
                other => panic!("{key}: unexpected field {other:?}"),
            }
        }
    }
}

#[test]
fn vault_creation_records_vault_create_not_the_move_core_deposit() {
    let doc = create_doc();
    // Vault::new's Ok tail: the move core's 0xb0-byte vaultDeposit is copied to rsp+0x238 and
    // dropped (0x44e1250); only the vault object is copied out, and no sink is called.
    let ok = doc.at("vault_new").at("ok");
    let calls: Vec<Vec<String>> = ok
        .at("calls")
        .arr()
        .iter()
        .map(|c| {
            c.arr()
                .iter()
                .map(|v| match v {
                    Json::Str(s) => s.clone(),
                    Json::Num(n) => n.clone(),
                    Json::Bool(b) => b.to_string(),
                    other => panic!("{other:?}"),
                })
                .collect()
        })
        .collect();
    assert_eq!(
        calls,
        vec![
            vec!["drop_delta", "0x238", "true"],
            vec!["memcpy", "0x8", "0xc8", "184"]
        ]
    );
    assert_eq!(ok.at("out_word0").uint(), 0);
    // The same accepted move that a deposit records as vaultDeposit records only vaultCreate here.
    let req = move_request();
    let accepted = MoveOutcome::Accepted {
        amount_usd: 10_000.0,
        vault: vault(),
        vault_equity_before: 0,
        overflows: Vec::new(),
    };
    assert!(matches!(
        deposit_events(&req, &accepted)[0].delta,
        LedgerDelta::VaultDeposit(_)
    ));
    // Every flag byte, with the fee its real flag-test run selects; the three bodies agree. A body-level
    // property: #115 passes only 0 (vault_create_flag_domain_is_zero_on_every_entry).
    let zero_side = flag_zero_side(&doc, "inner_a");
    for body in ["inner_b", "arm"] {
        assert_eq!(flag_zero_side(&doc, body), zero_side, "{body}");
    }
    for flag in 0..=u8::MAX {
        let fee = if zero_side.contains(&flag) {
            VAULT_CREATE_FEE
        } else {
            0.0
        };
        let events = create_events(creator(), vault(), 0x2540be400, flag, &accepted);
        assert_eq!(
            events,
            vec![LedgerEvent {
                users: vec![creator(), vault()],
                delta: LedgerDelta::VaultCreate(VaultCreate {
                    usdc: 10_000.0,
                    fee,
                    vault: vault(),
                }),
            }],
            "flag {flag:#x}"
        );
    }
    // Err: only the Ok side of Vault::new's result test reaches the sink call, in all three bodies.
    let branch = doc.at("static").at("vault_new_result");
    for body in ["inner_a", "inner_b", "arm"] {
        assert_eq!(branch.at(body).at("err_reaches_sink"), &Json::Bool(false));
    }
    let rejected = MoveOutcome::Rejected { reason: 0x2d };
    assert!(create_events(creator(), vault(), 0x2540be400, 0, &rejected).is_empty());
}

/// Review correction 3 of the create packet: every #115 entry into the three create bodies passes flag 0.
/// `static.flag_domain` records the census (each body's only references are its wrapper's two calls, the
/// wrapper's only reference is one call in an outer function) and the outer function's
/// `mov byte [rsp+7],0`, whose address closure +0x88 carries to the body's entry read. So the fee is always
/// 10000.0 and the xorpd tail is unreachable in #115.
#[test]
fn vault_create_flag_domain_is_zero_on_every_entry() {
    let doc = create_doc();
    let domain = doc.at("static").at("flag_domain");
    let accepted = MoveOutcome::Accepted {
        amount_usd: 10_000.0,
        vault: vault(),
        vault_equity_before: 0,
        overflows: Vec::new(),
    };
    for body in ["inner_a", "inner_b", "arm"] {
        let chain = domain.at("chains").at(body);
        let outer = chain.at("outer");
        let store = outer.at("store").arr();
        assert_eq!(store[1].str(), "byte ptr [rsp + 7], 0", "{body}");
        assert_eq!(store[2].str(), "c644240700", "{body}: mov byte [rsp+7], imm8 0");
        assert_eq!(
            outer.at("writes_to_flag_byte").arr(),
            &[Json::Str(store[0].str().to_string())],
            "{body}: the store is the only write to the flag byte"
        );
        assert_eq!(outer.at("pointer").arr()[2].str(), "closure +0x88", "{body}");
        let entry = chain.at("body").at("entry").arr();
        assert!(
            entry[1].arr()[1].str().ends_with(" + 0x88]"),
            "{body}: the body reads the flag through closure +0x88"
        );
        let census = domain.at("census").at(body);
        assert_eq!(census.at("callers").arr().len(), 2, "{body}");
        assert_eq!(census.at("wrapper_callers").arr().len(), 1, "{body}");
        let values: BTreeSet<u8> = domain
            .at("domain")
            .at(body)
            .arr()
            .iter()
            .map(|v| u8::try_from(v.uint()).unwrap())
            .collect();
        assert_eq!(values, BTreeSet::from([0]), "{body}");
        // The domain is exactly the flag-0 side of the real-byte flag-test runs; every other value only
        // reaches the xorpd tail, which no #115 entry supplies.
        assert_eq!(flag_zero_side(&doc, body), values, "{body}");
        let tail = domain.at("fee_tail").at(body).arr();
        assert_eq!(
            tail[0].str(),
            doc.at("static").at("fee_branch").at(body).at("fee_load").arr()[0].str(),
            "{body}"
        );
        match &tail[1] {
            Json::Num(n) => assert_eq!(n.parse::<f64>().unwrap(), VAULT_CREATE_FEE, "{body}"),
            other => panic!("{body}: {other:?}"),
        }
        for &flag in &values {
            assert_eq!(
                VaultCreate::from_frame(0x2540be400, flag, vault()).fee,
                VAULT_CREATE_FEE
            );
            let events = create_events(creator(), vault(), 0x2540be400, flag, &accepted);
            assert_eq!(
                events,
                vec![LedgerEvent {
                    users: vec![creator(), vault()],
                    delta: LedgerDelta::VaultCreate(VaultCreate {
                        usdc: 10_000.0,
                        fee: VAULT_CREATE_FEE,
                        vault: vault(),
                    }),
                }],
                "{body}"
            );
        }
    }
    // Vault::new is reached only through slot 0x64e7b90, called once from each body, so its r8 (the
    // flag) is 0 at every call.
    let new = domain.at("census").at("vault_new");
    assert_eq!(new.at("slot_calls").arr().len(), 3);
}

#[test]
fn distribution_rows_match_the_recording_handler() {
    // At 0x54a5d6e capture r12, the key and vault. At return read the vector
    // appended by 0x51ca4e0, including the bytes seen by the serializer.
    let rows = include_str!(
        "../../../research/work-items/RE-001-i3925-vaults-router-receivers/distribution.tsv"
    );
    let mut counts = [0; 3];
    for line in rows.lines() {
        let mut fields = line.split('\t');
        let converted: i64 = fields.next().unwrap().parse().unwrap();
        let user: Address = hex(fields.next().unwrap()).try_into().unwrap();
        let vault: Address = hex(fields.next().unwrap()).try_into().unwrap();
        let expected = hex(fields.next().unwrap());
        assert_eq!(fields.next(), None);
        counts[(converted.signum() + 1) as usize] += 1;
        let event = distribution_event(user, vault, converted);
        assert_eq!(event.users, [user]);
        let mut image = [0xa5; DELTA_LEN];
        event.delta.write_image(&mut image);
        assert_eq!(image[..0x24], expected);
        assert_eq!(image[0x24..], [0xa5; DELTA_LEN - 0x24]);
        assert_eq!(LedgerDelta::from_image(&image), Some(event.delta));
        image[0] = 4;
        assert_ne!(LedgerDelta::from_image(&image), Some(event.delta));
    }
    assert_eq!(counts, [104, 52, 371]);
}

#[test]
fn recording_create_routes_match_address_and_sink_in_lifecycle_order() {
    use vaults::address::{caller_address, CreateVaultRequest};

    let mut events = include_str!(
        "../../../research/work-items/RE-010-i3925-vaults-create-receivers/create.tsv"
    )
    .lines();
    let mut vectors =
        include_str!("../../action-dispatch/tests/data/vault_lifecycle_115.tsv").lines();
    let (mut accepted, mut rejected) = (0, 0);
    while let Some(line) = vectors.next() {
        if !line.starts_with("> create\t") {
            continue;
        }
        let fields: Vec<_> = line.split('\t').collect();
        let creator = [u8::from_str_radix(fields[1], 16).unwrap(); 20];
        let request = CreateVaultRequest {
            initial_usd: fields[2].parse().unwrap(),
            max_usdc_fee: (fields[3] != "-").then(|| fields[3].parse().unwrap()),
            nonce: fields[4].parse().unwrap(),
            name: fields[5].to_owned(),
            description: fields[6].to_owned(),
        };
        let reply = vectors.next().unwrap().strip_prefix("reply\t").unwrap();
        if reply.len() != 40 {
            rejected += 1;
            continue;
        }
        let vault = caller_address(&creator, &request).unwrap();
        assert_eq!(vault.as_slice(), hex(reply));
        let row: Vec<_> = events.next().unwrap().split('\t').collect();
        assert_eq!(row.len(), 4);
        assert_eq!(request.initial_usd, row[0].parse::<u64>().unwrap());
        let time = hex(row[3]).try_into().unwrap();
        let calls = create_sink_calls(
            &[0xa5; DELTA_LEN],
            creator,
            vault,
            request.initial_usd,
            0,
            time,
            [0; 32],
        );
        assert_eq!(calls.len(), 1);
        let actual = &calls[0].row;
        assert_eq!(actual.users.concat(), hex(row[1]));
        assert_eq!(actual.delta[..44], hex(row[2]));
        assert_eq!(&actual.image(0)[0xe8..0xf4], &time);
        let mut bad = actual.delta;
        bad[0] = 4;
        assert_ne!(
            LedgerDelta::from_image(&bad),
            LedgerDelta::from_image(&actual.delta)
        );
        accepted += 1;
    }
    assert_eq!(events.next(), None);
    assert_eq!((accepted, rejected), (55, 11));
}
