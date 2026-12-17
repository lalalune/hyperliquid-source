# RE-007: node #115 book chain check 0x3c09af0 (relocation-qualified)

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target: Linux x86-64 `hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Window: complete `.eh_frame` FDE `0x3c09af0..0x3c09c8a` (410 B, no LSDA),
  newly registered.
- Crate: `src/node115-risk-book-chain` (MIT, `#![forbid(unsafe_code)]`), against the
  unmodified indexmap 2.10.0 vendor copies in `src/node115-risk-spot-hold-release/vendor`.
- Claim status: relocation-qualified (410 B, 376 raw-equal, 10 relocation
  fields, 0 non-relocation differences); CFI rows equal the target FDE
  (`cfi.sh | cfi_compare.py`). Names and types are inferences. No gate changes.

## Observations (binary)

`0x3c09af0(self, key) -> bool`:

1. Looks `key` up in the `IndexMap<u64, u64>` at `self+0` (hasher
   `+0x38`, core get_index_of `0x3ed2180`, value at bucket `+0x10`);
   missing returns false.
2. Looks that value `a` up in the map of the same shape at `self+0x48`
   (hasher `+0x80`, the map of the registered `0x3c048f0`); missing returns false.
3. Looks the result `b` up in the map at `self+0xd8` (hasher `+0x110`,
   core `0x3ed2b10`, bucket `0x78`, key at `+0x70`: the map of the
   registered `0x3c06b50`), null-checks the value pointer, and returns
   `[value+0x30] == a`.
4. `key` keeps its own stack slot (`rsp+0x10`); `a` and `b` share `rsp+0x8`.
5. Reached only through GOT `0x64e4ed0` from `0x22e7f80`, `0x5af1960` and
   `0x5af1ba0` (`callers.py`).

## Inferences

- Source shape: `ids.get(&key)` directly, then two inlined by-value helpers
  (`ids2.get(&a).copied()`, `assets.get(&b)`), which is what gives the
  shared slot in step 4. The first build of this shape matched; no variants
  were needed.
- The struct layout agrees with the sibling packets
  (`../RE-007-node115-risk-book-lookups`, `../RE-007-node115-risk-indexmap-get-or-err`):
  two `IndexMap<u64, u64>` at `+0`/`+0x48`, rows at `+0x90`, the `0x78`-bucket
  map at `+0xd8`. The check reads as "the asset reached through both id maps
  points back to `a`"; the meaning of the maps is unknown.

## Reproduce

```
python3 research/work-items/RE-007-node115-risk-book-chain/verify.py --rebuild --report
sh research/work-items/RE-007-node115-risk-book-chain/cfi.sh | python3 research/work-items/RE-007-node115-risk-book-chain/cfi_compare.py
python3 research/work-items/RE-007-node115-risk-book-chain/callers.py 0x3c09af0
cargo +1.95.0 test --manifest-path src/node115-risk-book-chain/Cargo.toml --offline --locked
python3 research/work-items/RE-007-node115-risk-book-chain/register.py
```
`callers.py` needs `work/index/node-115-fde.tsv` from `make fde-index`.
Nothing here runs the captured node.
