# RE-007: node #115 book counter quote 0x3c06980 (relocation-qualified)

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target: Linux x86-64 `hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Window: complete `.eh_frame` FDE `0x3c06980..0x3c06b46` (454 B, no LSDA),
  newly registered (no registry window overlapped it before this packet).
- Crate: `src/node115-risk-book-counter` (MIT, `#![forbid(unsafe_code)]`), against the
  unmodified indexmap 2.10.0 vendor copies in `src/node115-risk-spot-hold-release/vendor`.
- Claim status: relocation-qualified (454 B, 418 raw-equal, 10 relocation
  fields, 0 non-relocation differences); CFI rows equal the target FDE
  (`cfi.sh | cfi_compare.py`). Names and types are inferences. No gate changes.

## Observations (binary)

`0x3c06980(out, self, idx, amount, ctx)` writes a 16-byte result to `out`:

1. `key = ctx[+0x08][idx].u64@0` over 32-byte elements, len `ctx+0x10`,
   `panic_bounds_check` on overflow (location `0x6476678`).
2. Looks `key` up in the `IndexMap<u64, u64>` at `self+0` (len==1 fast path,
   hasher `+0x38`, core get_index_of `0x3ed2180`); missing gives code 3.
3. Looks the value `a` up in the map at `self+0x90` (bucket `0xa0`, key `+0x98`,
   core `0x3ed2280`, the rows map of the registered `0x3c07530`); missing gives code 4.
4. `other = row+0x18` unless it equals `key`, else `row+0x38` unless it equals
   `key`, else code 1.
5. `ctx[+0x20][other]` over `0x158`-byte elements, `option::unwrap_failed`
   (location `0x64768d8`) when `other >= ctx+0x28`.
6. The vec at `+0x50` of that element (ptr `+0x58`, len `+0x60`) must have
   length 1, else code 0. Then `amount > 100_000_000` gives code 8,
   `== 100_000_000` code 9, otherwise `out = { [ptr], 100_000_000 - amount }`.
7. Error results are `{u8 code @0, 0 @8}`: the second word is a non-zero niche.
8. Codes 1/3/4 meet in one `al` phi; codes 0/8/9 are stored directly.
9. Reached only through GOT `0x64e4ee8`, from 20 call sites in 10 functions
   (`callers.py`, output in `offline.log`).

## Inferences

- Source shape: an inlined `Book` helper returning `Result<u64, Code>` for steps
  2-4 used with `?` (gives the merged phi of step 8), by-value inlined lookup
  helpers `id_of`/`row_of` (give the single shared key stack slot), and the px
  read before the amount checks (gives the target register order at the end).
- The struct layout agrees with the sibling packets
  (`../RE-007-node115-risk-book-lookups`, `../RE-007-node115-risk-book-chain`).
  Reading the row as a pair with two sides at `+0x18`/`+0x38` and `1e8` as a
  unit scale is a guess; the meaning of the maps is unknown.

## Negative results

Variant sources are not kept in the packet; their sizes are recorded in
`offline.log` (section "variant sweep"): direct `get` calls in the body, a
`Result` helper without by-value lookup helpers, and lookup helpers with the px
read after the amount checks (right size, registers differ in the tail).

## Reproduce

```
python3 research/work-items/RE-007-node115-risk-book-counter/verify.py --rebuild --report
sh research/work-items/RE-007-node115-risk-book-counter/cfi.sh | python3 research/work-items/RE-007-node115-risk-book-counter/cfi_compare.py
python3 research/work-items/RE-007-node115-risk-book-counter/callers.py 0x3c06980
cargo +1.95.0 test --manifest-path src/node115-risk-book-counter/Cargo.toml --offline --locked
python3 research/work-items/RE-007-node115-risk-book-counter/register.py
```
`callers.py` needs `work/index/node-115-fde.tsv` from `make fde-index`.
Nothing here runs the captured node.

## Review note (2026-12-17): attribution is placement-only

The only source anchor in this body is the panic Location 0x6476678, which decode_location.py decodes to
l1/src/spot_meta.rs:590:25 (see offline.log). The spot-meta token accessor is the same anchor RE-004 uses for
assets attribution. The 0x3c0xxxx neighbourhood also holds assets, exchange and dex-registry windows. The risk
attribution therefore rests on placement alone and is not established by caller or Location evidence. It should be
reassigned if a caller- or Location-based owner is established.
