# RE-002 #11389 · Critical-message tracker JSON encoders (partial)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Vendored-crates part 1 (issue #11389, earlier #3929). No gate change.

This packet registers **2 relocation-qualified windows, 1,394 bytes** (1,252 raw-equal bytes; no window is
raw-equal in full). Both are first-party serde_derive expansions (owner foundation, no dependency tag):

| #115 | bytes | function |
|---|---|---|
| 0x1509140 | 701 | `<Ignore as Serialize>::serialize` into serde_json's pretty serializer over `&mut Vec<u8>` |
| 0x1509820 | 693 | `<BugAlertAck as Serialize>::serialize` into the same serializer |

## Types (harness/src/lib.rs)

```rust
struct Ignore { until: NaiveDateTime, required_matches: Vec<String> }
struct CritMsgIgnores(Vec<Ignore>);
struct BugAlertAck { code_location: String, last_seen_before: NaiveDateTime }
struct BugAlertAcks(Vec<BugAlertAck>);
```

Field names, order and the newtype labels are read from #115 (strings at 0x465af8, 0x451ee0, 0x456640, 0x4659d7;
see also RE-001-node115-critical-message-repeat-throttle and RE-015-alert-tracker-init-115). The time field is
serialized by chrono 0.4.38's `NaiveDateTime` impl (`collect_str` of date, `T`, time; helper 0x159b5b0).
Crate set as in RE-002-i3929-p01-api-secrets-readers (serde 1.0.229, serde_json 1.0.152 path, rmp-serde 1.3.0,
tikv-jemallocator in its own crate), plus chrono 0.4.38 with `serde` and `std`. rustc 1.95.0, release,
ThinLTO, overflow checks on, `CARGO_INCREMENTAL=0`.

## Observations (offline.log)

- `match.py` accepts both bodies: same length, equal bytes outside relocation fields, consistent targets.
  References: 21 callees equal, 2 differ, 6 data equal, 6 panic locations equal below the crate directory.
- Control: `serde_json::to_string` (compact) instead of `to_string_pretty` gives 0 windows.

## Unknowns and leads (not registered)

- The rmp_serde side: `serialize_newtype_struct` 0x1599dc0/0x159a170 (931 B each) has our length and differs
  only because #115 passes the dereferenced writer to `write_array_len` 0x159f130 (718 B; ours 306 B) while ours
  passes the serializer. #115's `serialize_struct` 0x1599a70 (839 B) inlines `write_map_len`; ours is 118 B.
  The struct readers 0x1508e00 (Ignore) and 0x1509490 (BugAlertAck) call it. The writer type or inlining context
  differs; not resolved.
- The caller 0x1504c10 (file save, `rmp` extension check) is not reconstructed.

## Reproduce

```sh
bash research/work-items/RE-002-i3929-p01-crit-msg-encoders/regen.sh > offline.new.log
python3 tools/run_tests.py --only tests/test_i3929_p01_packets_115.py
(cd research/work-items/RE-002-i3929-p01-crit-msg-encoders && sha256sum -c MANIFEST.sha256)
```

`regen.sh` is the exact script behind `offline.log` (paths below $TMPDIR are printed as $TMPDIR).
