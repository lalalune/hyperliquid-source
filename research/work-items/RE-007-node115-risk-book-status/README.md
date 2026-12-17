# RE-007: node #115 book status 0x3c0f670 (relocation-qualified)

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target: Linux x86-64 `hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Window: complete `.eh_frame` FDE `0x3c0f670..0x3c0f83e` (462 B, no LSDA),
  newly registered (no registry window overlapped it before this packet).
- Crate: `src/node115-risk-book-status` (MIT, `#![forbid(unsafe_code)]`), against the
  unmodified indexmap 2.10.0 vendor copies in `src/node115-risk-spot-hold-release/vendor`.
- Claim status: relocation-qualified (462 B, 426 raw-equal, 10 relocation
  fields, 0 non-relocation differences); CFI rows equal the target FDE
  (`cfi.sh | cfi_compare.py`). Names and types are inferences. No gate changes.

## Observations (binary)

`0x3c0f670(self, idx) -> u8`:

1. `key = self[+0x18][idx].u64@0` over 32-byte elements, len `self+0x20`,
   `panic_bounds_check` on overflow (location `0x6476678`).
2. Searches a `BTreeSet<u64>` (root `self+0x210`, height `+0x218`; node keys at
   `+0x8`, len u16 at `+0x62`, edges at `+0x68`); found returns 1.
3. Looks `key` up in the `IndexMap<u64, u64>` at `self+0x58` (len==1 fast path,
   hasher `+0x90`, core get_index_of `0x3ed2180`); missing returns 0.
4. Looks the value up in the map at `self+0xe8` (bucket `0xa0`, key `+0x98`,
   core `0x3ed2280`); present returns 2, missing 1. Both lookups keep their
   `panic_bounds_check` (location `0x6493b30`).
5. So `self+0x58` holds the same four-map Book as `0x3c06980`/`0x3c09af0`
   (`ids` at `+0`, `rows` at `+0x90`).
6. `key` has its own stack slot (`rsp`); the id has `rsp+0x8`.
7. Reached only through GOT `0x64e4ee0`, from 12 call sites (`callers.py`,
   output in `offline.log`).

## Inferences

- Source shape: `ids.get(&key)` directly (step 6), an inlined by-value
  `row_of(a).is_some()` helper, and an early `contains` on the set. Return
  values 0/1/2 are modelled as a `repr(u8)` enum; naming the set "held" and
  the result a status is a guess.

## Negative results

Variant sizes are in `offline.log` ("variant sweep"): the set at `+0x208`
(wrong field offsets) and a by-value `id_of` helper for the first lookup
(builds 0x1b7 B instead of 0x1ce B).

## Reproduce

```
python3 research/work-items/RE-007-node115-risk-book-status/verify.py --rebuild --report
sh research/work-items/RE-007-node115-risk-book-status/cfi.sh | python3 research/work-items/RE-007-node115-risk-book-status/cfi_compare.py
python3 research/work-items/RE-007-node115-risk-book-status/callers.py 0x3c0f670
cargo +1.95.0 test --manifest-path src/node115-risk-book-status/Cargo.toml --offline --locked
python3 research/work-items/RE-007-node115-risk-book-status/register.py
```
`callers.py` needs `work/index/node-115-fde.tsv` from `make fde-index`.
Nothing here runs the captured node.

## Review note (2026-12-17): attribution is placement-only

The only source anchor in this body is the panic Location 0x6476678, which decode_location.py decodes to
l1/src/spot_meta.rs:590:25 (see offline.log). The spot-meta token accessor is the same anchor RE-004 uses for
assets attribution. The 0x3c0xxxx neighbourhood also holds assets, exchange and dex-registry windows. The risk
attribution therefore rests on placement alone and is not established by caller or Location evidence. It should be
reassigned if a caller- or Location-based owner is established.
