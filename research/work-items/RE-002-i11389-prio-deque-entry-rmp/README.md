# RE-002 (11389): msgpack Serialize of the order-book PriorityDequeEntry (keys t, k)

Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only: no captured binary was run and nothing touched the network.

## Result

Two complete `.eh_frame` `.text` FDEs, **636 B (577 B raw-equal)**, match the serde-derived
`<PriorityDequeEntry as Serialize>::serialize::<&mut rmp_serde::Serializer<Vec<u8>, StructMapConfig>>`
built with rustc 1.95.0 from the type below in every byte outside 4-byte relocation fields. The relocation
fields stay masked; none were filled from the target. Both windows are newly registered (ids
`node115-i11389-prio-deque-entry-<start>`, shard `research/byte-windows/vendored-p18-prio-deque-entry-rmp.json`),
component `orderbook`. The function is derive output for a first-party type, so it carries no dependency tag.

| window | bytes | raw-equal | caller (VecDeque iterator fold, 4 call sites) |
| --- | ---: | ---: | --- |
| 0x4496850 | 318 | 286 | 0x450bff0 (sites 0x450c042, 0x450c091, 0x450c0cc, 0x450c17c) |
| 0x5191920 | 318 | 291 | 0x4ff25a0 (sites 0x4ff2602, 0x4ff2651, 0x4ff269c, 0x4ff274d) |

```rust
pub struct PriorityRate(pub u32);
pub struct PriorityKey { pub r: PriorityRate, pub o: u64 }
pub struct PriorityDequeEntry { pub t: chrono::NaiveDateTime, pub k: PriorityKey }
```

The field names and order come from the reader type in
`research/work-items/RE-001-node115-state-json-readers/harness/l/src/book.rs` (line 48,
`PriorityDequeEntry { t: Time, k: PriorityKey }`, the element of `Level.q: VecDeque<_>`).

## Observations

- Both node 115 bodies test the struct-map flag of the serializer (byte +0xb), write a 2-entry map
  (rmp `write_map_len`) or array header, then the key `t` (one byte at 0x7d0bd8) through rmp `write_str`,
  the field at +0x10 through `Serializer::collect_str`, the key `k` (one byte at 0x7d1149), and the field at +0
  through a separate Serialize function (0x4494bf0 / 0x518fc40). The test reads both key bytes from the target.
- `0x41b0a80` / `0x5307510` (the collect_str callees) are equal outside relocations to our chrono 0.4.38
  `NaiveDateTime` collect_str instance (337 B): it writes the date with Debug, the byte 0x54 (`T`) and the
  time with Debug, the chrono serde format. Those two extents are registered by other packets and not credited here.
- Instruction diffs (packet `RE-002-i11389-book-order-rmp-fields` `insn_diff.py`): 83 of 83 instructions equal in place
  for both windows (`offline.log`).

## Build settings that decide the bytes (logged)

- `PriorityKey::serialize` must have a second user, or it is inlined into the entry serializer and the entry
  comes out 518 / 832 B (control in `offline.log`). The harness gives it one through
  `Level.p: BTreeMap<PriorityKey, u64>`, modelled on the reader type `Level.p` (`L1Map<PriorityKey, BookOrderKey>`).
  In node 115, 0x4494bf0 has two direct callers (0x416fe4c, 0x4496943). This is a build device, not a claim
  about which second user node 115 has.
- codegen-units 8, ThinLTO, opt-level 3, overflow checks, `rmp_serde::to_vec_named`, jemalloc, CARGO_INCREMENTAL=0.

## Not matched (unknowns)

- `PriorityKey::serialize`: node 115 0x4494bf0 is 276 B, ours 279 B: node 115 passes the u64 field by value
  (`mov rdx,[r15]`) where ours passes a pointer, which suggests a newtype `Oid(u64)` with its own Serialize call.
  Not registered here (0x4494bf0 already has a window from another packet).
- The rmp callees (`write_map_len`, `write_array_len`, `write_str`) differ in length from ours
  (`census.json`, `calls`); the VecDeque iterator folds (574 B in node 115) come out 606 B in this harness.
- The real Time type: node 115 behaviour equals chrono NaiveDateTime serialization; a newtype around it with a
  transparent Serialize would give the same bytes.

## Reproduce

Rust 1.95.0, Python 3.11+, the offline crate cache with the crates locked in `harness/Cargo.lock`.

```sh
p=research/work-items/RE-002-i11389-prio-deque-entry-rmp
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/census.py --verify
CARGO_TARGET_DIR="$TMPDIR/pd" python3 -B $p/census.py --verify --rebuild
python3 tools/run_tests.py --only tests/test_i11389_prio_deque_entry_rmp_115.py
```
