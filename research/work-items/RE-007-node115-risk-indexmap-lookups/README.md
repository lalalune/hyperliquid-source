# RE-007: node #115 IndexMap lookups 0x3c06c10 and 0x3c048f0 (relocation-qualified)

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target: Linux x86-64 `hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Windows (complete `.eh_frame` FDE extents, no LSDA, both newly registered):
  `0x3c06c10..0x3c06c95` (133 B) and `0x3c048f0..0x3c04998` (168 B)
- Crate: `src/node115-risk-indexmap-lookups` (MIT, `#![forbid(unsafe_code)]`),
  indexmap 2.10.0 / hashbrown 0.15.4 / equivalent 1.0.2 from the unmodified
  vendor copies in `src/node115-risk-spot-hold-release/vendor`.
- Claim status: both windows are relocation-qualified (0 non-relocation
  differences) and their unwind rows equal the target FDE rows. Names, the
  owning types and the risk attribution are inferences. No gate changes.

## Result (`verify.py --rebuild --report`, archived in `offline.log`)

| window | bytes | raw-equal | relocation fields | non-relocation differences |
|---|---|---|---|---|
| `0x3c06c10` require_row | 133 | 127 | 2 (8 B) | 0 |
| `0x3c048f0` value_of | 168 | 154 | 4 (16 B) | 0 |

Relocation fields resolve to `0x47172c0` (IndexMap::hash, shared by both),
`0x3ed2280` / `0x3ed2180` (IndexMapCore::get_index_of, one per map type),
Location `0x6493b30` and the `panic_bounds_check` GOT slot `0x64df620`.
The first three are already registered foundation windows. Six negative
controls (one flipped free byte, a window shifted by one byte, no relocation
mask; per window) all fail to qualify. `cfi.sh` prints the built and target
CFI rows; they are identical at every offset for both FDEs.

## Observations (binary)

1. `0x3c06c10(out, self, key: u64)`: reads entries ptr/len at
   `self+0x98`/`self+0xa0`. len 0 writes u16 `0xfc` to `*out`; len 1
   compares `key` with `[ptr+0x98]`; otherwise calls `0x47172c0([self+0xc8],
   [self+0xd0], key)` then `0x3ed2280(self+0x90, hash, &key)` and tests
   `rax == 1`. Found writes `0x1a2`, not found `0xfc`. Returns `out`.
2. The only direct caller, `0x46dbba0` (call at `0x46dbfcf`), compares the
   returned tag with `0x1a2` and copies the result out when it differs.
3. `0x3c048f0(self, key: u64) -> (rax, rdx)`: entries ptr/len at
   `self+0x50`/`self+0x58`, hasher keys `self+0x80`/`self+0x88`, core at
   `self+0x48`; len 1 compares `key` with `[ptr+8]`; otherwise
   `0x3ed2180` returns (found, index). The index is bounds-checked against
   len (Location `0x6493b30` =
   `/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map.rs:762:26`) and
   `[ptr + idx*24 + 0x10]` is returned with `rax = 1`.
4. `0x3c048f0` has no rel32 call or jmp site. Its only data reference is GOT
   slot `0x64e9578`, used by `call [rip]` at `0x38e73db` in `0x38e6d40`,
   which saturates an f64 to u64 and passes it as the key (`callers.py`).

## Inferences

- `0x3c06c10` is `if map.contains_key(&key) { Ok(()) } else { Err(E::v0xfc) }`
  with `Result<(), E>` returned in memory, tag u16 at offset 0, Ok niche
  `0x1a2` (so `E`'s discriminant range ends at `0x1a1`). The map is an
  `IndexMap<u64, V, RandomState>` at `self+0x90` whose bucket puts the key
  at `+0x98`; the rebuild uses a 0x90-byte, 16-aligned value to get that
  layout. The value type is not recovered.
- `0x3c048f0` is `IndexMap<u64, u64>::get(&key).copied()` (line 762 is
  `&self.as_entries()[i]` in `IndexMap::get`), map at `self+0x48`.
- The tag values `0xfc`/`0x1a2` follow the same u16-tagged error enum as the
  spot hold raise (`0xfa`); what variant `0xfc` names is unknown.

## Unknowns and limits

- Risk attribution rests on placement in the spot-clearinghouse code range
  (`0x3bf4b00`..`0x3c0daf0`) only; neither caller (`0x46dbba0`,
  `0x38e6d40`) is registered or identified.
- Inlining: the target keeps IndexMap::hash and IndexMapCore::get_index_of out
  of line. In this crate that happens only with sibling users of the same map
  types (one `entry().or_insert` and one `raw_entry_v1().from_key_hashed_nocheck`
  per map). `scan.sh` records the negative variants: no siblings inlines
  everything (0x29d / 0x28f B), `get_mut` siblings outline the whole
  IndexMap::get_index_of (0x2c / 0x47 B), `entry` siblings alone outline only
  the hash (0x16d / 0x159 B). The siblings are a build device, not a claim
  about the original source.

## Reproduce

```
python3 research/work-items/RE-007-node115-risk-indexmap-lookups/verify.py --rebuild --report
sh research/work-items/RE-007-node115-risk-indexmap-lookups/scan.sh
sh research/work-items/RE-007-node115-risk-indexmap-lookups/cfi.sh
python3 research/work-items/RE-007-node115-risk-indexmap-lookups/callers.py 0x3c06c10 0x3c048f0
python3 research/work-items/RE-007-node115-risk-indexmap-lookups/location.py 0x6493b30
cargo +1.95.0 test --manifest-path src/node115-risk-indexmap-lookups/Cargo.toml --offline --locked
python3 research/work-items/RE-007-node115-risk-indexmap-lookups/register.py
```
`callers.py` needs `work/index/node-115-fde.tsv` from `make fde-index`.
Nothing here runs the captured node.
