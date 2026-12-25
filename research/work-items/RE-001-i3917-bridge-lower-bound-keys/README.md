# RE-001 #3917 · four B-tree `lower_bound` instances in node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Four complete #115 functions, 1,771 bytes, newly registered (three in the first commit, 0x4d38e70 in the second). Each is
`alloc::collections::btree::navigate::NodeRef::lower_bound` (std generic code), so each row carries
dependency `rust-alloc` and is not first-party credit.

| start | bytes | equal outside operands | key layout read from #115 | component (caller) |
|---|---:|---:|---|---|
| 0x35c0bd0 | 287 | 283 | 1-byte fieldless enum, derived `Ord` | foundation (0x3ce91a0) |
| 0x35c0f20 | 697 | 693 | 1-byte niche enum: variant 15 holds an 8-value enum, others stored as 8..=22 | foundation (0x3ce9710) |
| 0x35c0a10 | 437 | 433 | 12 bytes `(i32, u32, u32)`, derived `Ord` (signed first word) | abci (0x3bec320) |
| 0x4d38e70 | 350 | 346 | set of 8-byte references to a 4-byte key compared as big-endian bytes (`&Ipv4Addr`), no values | node-runtime (firewall check 0x4d56d10) |

The only operand in each body is the `.rodata` jump table over the four `SearchBound` cases
(#115 tables at 0x797c6c, 0x797c8c, 0x797c5c, 0x912fc4). `verify.py` checks that every table entry lands inside its
own function. All 1,771 single-byte flips and the omission of each operand are rejected. Commands and output
are in `offline.log`.

## Source
`probe/probe.rs` instantiates `bridge::small_map::SmallMap<K, V24>::retain` (from `src/bridge`) for the three
key types, and `BTreeSet<&Ipv4Addr>::retain` (whose extract_if calls `lower_bound` with `SearchBound::AllIncluded`, as the #115 caller does with `ecx = 2`). rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, `codegen-units = 16`, under an empty
`CARGO_HOME` (no registry crates).

## Observations, inferences, unknowns
- Observed: leaf nodes put `len` at +0x112 (1-byte keys) or +0x196 (12-byte keys) and edges after the keys;
  values take 11 × 24 bytes from +8. The key compares are `movzx` + signed `setl/setg` for the enum keys,
  and signed then unsigned 32-bit compares for the time key.
- Inferred: the value size is 24 bytes and the keys are as tabled. A `u8` key compiles to an unsigned byte
  compare (`seta`/`sbb`) and does not match 0x35c0bd0. The 12-byte key has the layout of a
  `chrono::NaiveDateTime`-like (days, secs, nanos) time; the probe's `Time` is a stand-in.
- Unknown: the real key and value type names; for 0x4d38e70 a `[u8; 4]` key would order the same way. The #115 callers (0x3ce91a0, 0x3ce9710, 0x3bec320) are not
  `SmallMap::retain` and are not reproduced here; only `lower_bound` is shared code. Component attribution
  follows the owner table rows of those callers.

## Replay
- `python3 research/work-items/RE-001-i3917-bridge-lower-bound-keys/verify.py` (committed bodies against #115)
- `python3 research/work-items/RE-001-i3917-bridge-lower-bound-keys/verify.py --build` (compiles twice, requires the committed output)
- `python3 tools/run_tests.py --only tests/test_bridge_i3917_lower_bound_keys_115.py`
