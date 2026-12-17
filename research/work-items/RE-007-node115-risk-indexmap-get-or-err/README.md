# RE-007: node #115 IndexMap get-or-error lookups 0x3c068c0 and 0x3c06b50 (relocation-qualified)

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target: Linux x86-64 `hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Windows (complete `.eh_frame` FDE extents, no LSDA, both newly registered):
  `0x3c068c0..0x3c0697f` (191 B) and `0x3c06b50..0x3c06c08` (184 B)
- Crate: `src/node115-risk-indexmap-get-or-err` (MIT, `#![forbid(unsafe_code)]`),
  built against the unmodified indexmap 2.10.0 / hashbrown 0.15.4 /
  equivalent 1.0.2 copies in `src/node115-risk-spot-hold-release/vendor`.
- Claim status: both windows relocation-qualified (0 non-relocation
  differences); unwind rows equal the target FDE rows (`cfi.sh`). Names,
  value types and the risk attribution are inferences. No gate changes.

## Result (`verify.py --rebuild --report`, archived in `offline.log`)

| window | bytes | raw-equal | relocation fields | non-relocation differences |
|---|---|---|---|---|
| `0x3c068c0` row | 191 | 177 | 4 (16 B) | 0 |
| `0x3c06b50` asset | 184 | 170 | 4 (16 B) | 0 |

Relocations resolve to IndexMap::hash `0x47172c0`, IndexMapCore::get_index_of
`0x3ed2280` (row) and `0x3ed2b10` (asset), all already registered foundation
windows, Location `0x6493b30` (`z_vendor/indexmap/src/map.rs:762:26`, the
`as_entries()[i]` in IndexMap::get) and the `panic_bounds_check` GOT slot
`0x64df620`. Six negative controls fail to qualify.

## Observations (binary)

Both take `(out, self, key: u64)` and write a 16-byte `Result` to `out`:
byte 0 = 1 and byte 1 = error code on failure, byte 0 = 0 and `[out+8]` = a
pointer to the value on success.

1. `0x3c068c0`: the map of the registered `0x3c06c10` (entries
   `self+0x98`/`0xa0`, single-entry key at `+0x98`, core `self+0x90`,
   hasher `self+0xc8`/`0xd0`). Bucket stride `0xa0` (`idx*5 << 5`).
   Error code `0x04`.
2. `0x3c06b50`: a map with entries `self+0xe0`/`0xe8`, single-entry key at
   `+0x70`, core `self+0xd8`, hasher `self+0x110`/`0x118`, bucket stride
   `0x78`. Error code `0x18`.
3. Both test the computed value pointer `entries_ptr + idx*stride` for null
   before returning it, which places the value at bucket offset 0.
4. Neither has a rel32 call site. `0x3c068c0` is reached through GOT slot
   `0x64e69e0` from `0x46dbba0` (also the only caller of `0x3c06c10`),
   `0x283b5b0`, `0x567c830` and `0x567d220`; `0x3c06b50` through
   `0x64e7d80` from `0x2c59960`, `0x55cfe90` and `0x55d1ff0` (`callers.py`).

## Inferences

- Both are `map.get(&key).ok_or(E::code)` with `E` a fieldless u8 enum, so
  `Result<&V, E>` is `{tag u8, E u8, &V}` returned in memory.
- The rebuild's value types only reproduce the layout: `Row` (0x90 B, 16-byte
  aligned) and `Asset` (0x68 B with a `String` first, whose niche puts the
  value first in the bucket). The real types and what error codes `0x04` and
  `0x18` name are unknown.
- As in `../RE-007-node115-risk-indexmap-lookups`, one `entry().or_insert_with`
  and one `raw_entry_v1().from_key_hashed_nocheck` sibling per map keep the
  hash and core lookup out of line as in the target; they are a build device.

## Unknowns

- Risk attribution rests on placement in the spot-clearinghouse code range
  and on sharing a map and caller with `0x3c06c10`; no caller is identified.

## Reproduce

```
python3 research/work-items/RE-007-node115-risk-indexmap-get-or-err/verify.py --rebuild --report
sh research/work-items/RE-007-node115-risk-indexmap-get-or-err/cfi.sh
python3 research/work-items/RE-007-node115-risk-indexmap-get-or-err/callers.py 0x3c068c0 0x3c06b50
python3 research/work-items/RE-007-node115-risk-indexmap-get-or-err/location.py 0x6493b30
cargo +1.95.0 test --manifest-path src/node115-risk-indexmap-get-or-err/Cargo.toml --offline --locked
python3 research/work-items/RE-007-node115-risk-indexmap-get-or-err/register.py
```
`callers.py` needs `work/index/node-115-fde.tsv` from `make fde-index`.
Nothing here runs the captured node.
