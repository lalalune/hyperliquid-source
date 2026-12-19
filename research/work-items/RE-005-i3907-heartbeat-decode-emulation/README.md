# RE-005 #3907: the #115 Option<HeartbeatSnapshot> decoder runs end to end from wire bytes

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes and no byte windows registered. This
  packet adds behaviour vectors and one crate fix (drop order on a trailing-map failure).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses with half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `8f8c1dcafa`.
- Claim status: the rows are observations, produced by interpreting the target instructions. The Rust types
  (`HeartbeatSnapshot`, `ValidatorStakes`, `ValidatorMap`, `BTreeSet<Validator>`) are the crate's models from
  [RE-005-ser-a-heartbeat](../RE-005-ser-a-heartbeat/README.md), which established the wire order; this packet
  runs the whole decoder from bytes and compares results, errors, cursor, budget and allocator calls.
- Scope: the issue's behaviour criterion (truncated, over-limit and invalid input; allocation failure) for one
  complete record decoder with nested options, a set and two maps.

## Functions run as target code

The 44 functions of [RE-005-i3907-keyed-map-decode-emulation](../RE-005-i3907-keyed-map-decode-emulation/README.md)
(the stakes map is its `u64_map`, `0x2dd27c0`) plus these 18. `verify.py` imports that packet's harness
(allocator, `memcpy`/`memcmp` doubles, GOT bindings) after checking its SHA-256, and checks that each function
below is an FDE start and records its extent.

| Function | FDE extent | Role |
| --- | --- | --- |
| `0x232b210` | `..0x232b364` | outer option tag, then `0x2702800`; result tag 2 = `None`, 3 = error |
| `0x2702800` | `..0x2702b58` | snapshot: prefix, trailing vector, trailing map, cleanup |
| `0x2cf04a0` | `..0x2cf0785` | prefix: `Option<ValidatorStakes>` then `Option<BTreeSet<Validator>>` |
| `0x2707930` | `..0x2707a91` | `ValidatorStakes`: map `0x2dd27c0`, then set `0x232b4e0` |
| `0x232b4e0` | `..0x232b855` | `BTreeSet<Validator>`: length, claim, per-key unclaim, read, search, insert |
| `0x26de060`, `0x1c83b40` | `..0x26de175`, `..0x1c844da` | set leaf insert and node split |
| `0x232cb60` | `..0x232cd83` | trailing vector (element `0x29356c0`) |
| `0x2db0090` | `..0x2db01b1` | trailing map: sort, dedup, ring or tree |
| `0x23a87b0` | `..0x23a8930` | its tree collector |
| `0x4f44890`, `0x4f39af0` (GOT `0x64e8658`, `0x64e5468`) | | the two long sorts, with `0x4f82db0`, `0x4faa980`, `0x4e8b1e0` (GOT `0x64eb588`) |
| `0x2e064e0`, `0x2784440`, `0x2447f90` | | drops: stakes in the prefix, stakes in the snapshot, set (dying-leaf iterator) |

Coverage: 2,322 of 3,318 instructions of these 18 FDEs are interpreted (per function in
[verification.json](verification.json)). Not reached: unwind landing pads, panic arms, and the long sorts'
quicksort paths.

## Evidence

[vectors.tsv](vectors.tsv) has 748 rows. Each records the input, limit and refused allocation, then:

- the result: `none`, the error, or each option's content. Sets list their keys in iteration order (walked
  through the B-tree: parent links, parent indices, 1..11 keys per node, node sizes 232 and 328). Maps give the
  ring capacity or the tree, and the `key:value` entries in order;
- the live allocation sizes, which must be exactly the result's nodes and buffers;
- the cursor, the stored `bytes_read` and every allocator call in order.

Inputs:

1. The outer tag: empty, 0, 2, 255, 1 then nothing.
2. All 18 combinations of stakes (absent, empty, three rows with a repeat), set (absent, empty, four keys with a
   repeat) and trailing map (empty, three rows with a repeat).
3. Sets of 11, 12, 23, 30, 100 and 200 keys, ascending, descending and shuffled with repeats, at both positions.
4. Maps of 64, 65, 66 and 130 rows at both positions, and 140 trailing rows with repeats.
5. Option tags 2 and 255 at each tag position, after the earlier fields.
6. A non-u64 varint byte (`0xfe`) in a row of the stakes map and of the trailing map.
7. The full snapshot (297 bytes) cut at every byte, and every limit from 0 up to two past the first that succeeds.
8. Refusal of each allocation of the full snapshot (11 rows) and of a larger one with trees (17 rows).

### Observed behaviour

1. **Option tags.** Each of the three tags reads one byte: 0 is absent, 1 present, anything else
   `UnexpectedVariant` with that option's type name (`0x5eb0c5`, `0x5eb108`, `0x5eb150`, lengths 0x43, 0x48,
   0x65) and the range at `0x451270`. With a limit each tag adds 1 to `bytes_read` before the check, so the
   failing claim stays counted (limit 0: `bytes_read` 1, nothing consumed).
2. **Set.** It reads the length (claim 8), claims `20 * len`, then for each key gives 20 back, reads the key
   (claim 20), searches with `memcmp(20)` and inserts. A set therefore ends at its up-front claim. Nodes are
   allocated as keys arrive (232-byte leaves, 328-byte internal nodes); a repeated key allocates nothing.
   The maps claim 32 per row and read 28, so the full snapshot needs a limit of 355 but ends with `bytes_read`
   343 (3 + 3 rows short by 4). The limit rows step through these claims: 1 (outer tag), 2 (stakes tag), 10,
   106 (stakes vector), 162 (stakes set), 163 (set tag), 171, 251 (set), 259 and 355 (trailing vector).
3. **Order of work.** Stakes map, stakes set, optional set, trailing vector, trailing map. Errors stop at the
   failing field with that field's error and cursor.
4. **Cleanup.** A failure after the stakes frees what was built. When the trailing vector fails,
   `0x2702800` frees its buffer, then calls `0x2784440` on the stakes (map, then set), then drains the optional
   set with `0x2447f90`: the stakes go before the set.
5. **Allocation failure.** Vector and ring buffers reach `0x141e264` with `(8, size)`; set nodes reach
   `0x141e251` with `(8, 232)` or `(8, 328)`.

### Target mutation controls

| Edit | Rows changed |
| --- | ---: |
| `0x232b522` set claim per key `0x14 -> 0x15` | 259 |
| `0x232b63b` set unclaim per key `-0x14 -> -0x13` | 203 |
| `0x232b6df` set search `memcmp` length `20 -> 19` | 58 |
| `0x2cf0533` stakes option present tag `1 -> 2` | 749 |
| `0x2cf0645` set option present tag `1 -> 2` | 459 |
| `0x2db00d1` trailing map ring/tree split `0x40 -> 0x3f` | 1 |

## Implementation and comparison

[`src/bincode-fork/tests/heartbeat_decode_emulation_115.rs`](../../../src/bincode-fork/tests/heartbeat_decode_emulation_115.rs)
decodes each row with `HeartbeatSnapshot::decode_optional` under a recording global allocator and compares the
result text, error, cursor, `bytes_read` and the ordered allocator calls. For refused rows it checks the calls up
to the refused request and the handler's `(8, size)`.

**Divergence found and fixed.** The crate decoded the three snapshot fields directly into the struct
expression. When the trailing map failed, Rust dropped the already decoded fields in reverse order: the optional
set before the stakes. The target drops the stakes first (item 4 above). 193 rows (88 cuts, 104 limits, one
varint error) had a different call order. `src/bincode-fork/src/de/heartbeat.rs` now decodes the two options as
one private `Prefix` value, as `0x2cf04a0` returns them, and moves its fields into the snapshot only after the
trailing map succeeds. A failed trailing map drops `Prefix` whole, in field order. The public type is unchanged.
All 748 rows now agree. The other bincode-fork tests still pass.

[`rust_mutants.py`](rust_mutants.py) applies seven wrong models; all fail:

| Wrong model | Fails on |
| --- | --- |
| fields decoded one by one (the previous model) | calls |
| `Prefix` with the set declared first | calls |
| set option decoded before the stakes option | result |
| `ValidatorStakes`: set before map | result |
| set without the per-key unclaim | calls (an earlier limit error) |
| set keys collected into a vector, then inserted | calls |
| another type name in the stakes diagnostic | error |

## Reproduce

```sh
p=research/work-items/RE-005-i3907-heartbeat-decode-emulation
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py          # rows, coverage and 6 target mutants must match (about 15 s)
python3 -B $p/rust_mutants.py    # 7 wrong Rust models must fail
(cd src/bincode-fork && cargo +1.95.0 test --offline --test heartbeat_decode_emulation_115)
```

Needs Python 3 with capstone and rustc 1.95.0. [offline.log](offline.log) holds the output.

## Limitations

- The tree height and the B-tree node internals are checked on the target side only.
- Unwind paths (a panic inside a drop) and the sorts' quicksort paths are not run.
- `Decode` for `HeartbeatSnapshot` without the outer tag (the crate's direct `decode`) is covered only through
  `decode_optional`, which calls it.
- The units of the stakes values and of the trailing map remain unassigned, as in the earlier packet.
