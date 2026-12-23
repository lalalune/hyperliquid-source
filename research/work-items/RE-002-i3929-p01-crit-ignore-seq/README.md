# RE-002 #11389 · serde_json readers of the crit_msg_ignore and bug-alert-ack tracker files (partial)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Vendored-crates part 1 (issue #11389). No gate change.

This packet registers **4 relocation-qualified windows, 2,331 bytes** (2,142 raw-equal bytes; no window is raw-equal
in full, because each has relocation fields). They are serde_json 1.0.152 / serde_core 1.0.229 generic code
instantiated over first-party foundation types, so they are tagged component `foundation`, dependency
`vendored-crates`, like the registered BugAlertAck sequence reader `node115-ack-sequence-1595f40`.

| #115 | bytes | function |
|---|---|---|
| 0x1574840 | 536 | `serde_json::de::from_trait::<StrRead, CritMsgIgnores>` (`from_str` of `CritMsgIgnores(Vec<Ignore>)`) |
| 0x15959f0 | 784 | `<&mut serde_json::Deserializer<StrRead>>::deserialize_seq` with `VecVisitor<Ignore>` |
| 0x151af40 | 587 | `VecVisitor<Ignore>::visit_seq` over serde_json `SeqAccess` |
| 0x1574d70 | 424 | `serde_json::de::from_trait::<StrRead, BugAlertAcks>` (`from_str` of `BugAlertAcks(Vec<BugAlertAck>)`) |

The part list labels of these entries (h2/serde_core neighbours, "oneshot Sender::send" for 0x151af40) name
neighbouring windows, not these functions.

## Source

`build.sh` copies the harness of `RE-010-alt-trading-state-json-decoders` and applies the edits of
`RE-002-i3929-elf-ack-sequence/build.sh` (serde_json 1.0.152 from `src/global-constants/vendor`, the `second`
feature, path remap). It adds the two record types and their newtypes, with the field order of
`src/node115-date-time-display/src/ack_codec.rs`:

```rust
struct Ignore { until: DateTime, required_matches: Vec<String> }      // 40 bytes
struct CritMsgIgnores(Vec<Ignore>);
struct BugAlertAcks(Vec<BugAlertAck>);
```

and decodes both newtypes through the harness's `use_it` (`serde_json::from_str`). rustc 1.95.0, release,
ThinLTO, overflow checks on, `CARGO_INCREMENTAL=0`. `match.py` is the matcher of the other p01 packets (unchanged
copy); `packet.json` limits it to the four extents.

## Observations (offline.log)

- Binary chain (static): read_typed `CritMsgIgnores` 0x15039e0 (registered) calls 0x1574840, which calls 0x15959f0,
  which calls 0x151af40. At 0x151b008 the visitor passes the name `Ignore` (0x465af8, length 6) and the field table
  0x63fc178, whose two RELATIVE relocations give `until` (0x465afe) and `required_matches` (0x451ee0), to the
  Ignore struct reader 0x1597e80 (registered as `alt-state-type-1597e80`). 0x1574d70 calls the registered
  BugAlertAck sequence reader 0x1595f40.
- All four rebuilt bodies have the FDE length and equal bytes outside their relocation fields. References: 20 callees
  equal, 4 differ, 15 not in the build (allocator and unwind imports), 3 data equal, 6 data not in the build, 3 Locations equal.
- The differing callees: 0x1597e80 (the Ignore struct reader; this harness's `DateTime` reader differs from the
  one that matched it in RE-008), and `Deserializer::peek_error` 0x1575390 (three windows). The windows are
  therefore relocation-qualified, not linked.
- Negative control: decoding `Vec<Ignore>` and `Vec<BugAlertAck>` directly (`build.sh DIR vec`) still gives
  0x15959f0 and 0x151af40, but neither `from_trait` matches. The newtypes are what the node decodes (read_typed passes the name
  `CritMsgIgnores`, see RE-001-i3929-crit-ignores).

## Unknowns

- `DateTime` is the harness's 12-byte representative of chrono's `NaiveDateTime`; the node's `until` reader is
  only matched through RE-008. `peek_error` differs from #115 in this build.

## Reproduce

```sh
bash research/work-items/RE-002-i3929-p01-crit-ignore-seq/regen.sh > work/ci.log
diff <(grep -v Finished work/ci.log) <(grep -v Finished research/work-items/RE-002-i3929-p01-crit-ignore-seq/offline.log)
python3 research/work-items/RE-002-i3929-p01-crit-ignore-seq/match.py --packet research/work-items/RE-002-i3929-p01-crit-ignore-seq
```
