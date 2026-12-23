# RE-001-i11390-p03-l70-slice-drop: slice drop 0x24b2fa0 and VecDeque drop 0x24fd330 match outside relocations

Issue #11390 (rust-core lane p03). Target node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result (from `offline.log`)

| #115 window | Bytes | Raw-equal | Function |
| --- | ---: | ---: | --- |
| `0x24b2fa0` | 276 | 249 | `drop_in_place::<[E]>`, E = 0x60-byte record |
| `0x24fd330` | 262 | 226 | `<VecDeque<([u64; 6], Pair)> as Drop>::drop` |

2 windows, 538 bytes, 475 raw-equal. 0x24b2fa0 is newly registered. 0x24fd330 was registered before as
node115-i3929-hse-24fd330 ("type not identified: same compiled body as 0x24fb750, 4 of 9 destinations", from
RE-002-node115-partial-sibling-bodies); this commit replaces that row with the source-built window, whose nine
reference destinations all check out. Both (component foundation; dependency rust-core for the
slice drop glue, rust-alloc for the VecDeque drop). Each is a complete #115 `.eh_frame` FDE equal to the rebuilt body
outside the 4-byte relocation fields; `packet.py --verify` checks every field destination and rejects 474 one-bit
changes; a fresh rebuild gives the same bodies.

## Observed, inferred, open

Observed: `0x24b2fa0` walks `len` elements of 0x60 bytes; at +0x40 each holds an L1Map whose large form (capacity
word `i64::MIN`) is turned into a B-tree `IntoIter` and dropped by `0x24822a0`, and whose small form calls
`0x24fd330` and frees `cap * 0x70` bytes. The cleanup pad drops the remaining elements with `0x24b26a0`. `0x24fd330`
has 20 rel32 callers, `0x24b2fa0` 30.

Inferred: E is the layout-equivalent record `(u64, S3<Option<u64>, [u64; 5], L1<[u64; 6], Pair>>)` that
`RE-002-node115-rust-core-p02-state-drops` uses for `0x24b26a0` (its drop is "function equal" here). The harness is a
copy of that packet `common.rs` and `peeked` bin with one more line that keeps `drop_in_place::<[E]>` out of line;
the real record type is not named. In this build the B-tree `IntoIter` drop is 1,829 bytes against 1,871 in #115 (a
call target, not credited here).

## Build

Rust 1.95.0, profile `cgu8` of that harness (`opt-level = 3`, `lto = "thin"`, `overflow-checks = true`,
`codegen-units = 8`), tikv-jemallocator 0.6.0, serde_json 1.0.154, indexmap 2.7.1 from the offline registry cache
(as in the p02 packet), `-Csave-temps`. Relocation fields are decoded from #115 and checked against the names in the
object, not linked.

```
sh research/work-items/RE-001-i11390-p03-l70-slice-drop/rebuild.sh NEW_TARGET_DIR
python3 tools/run_tests.py --only tests/test_i11390_p03_l70_slice_drop_115.py
```
