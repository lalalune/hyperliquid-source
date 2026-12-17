# RE-007: node #115 book lookups 0x3c07530 (relocation-qualified) and 0x3c087b0 (partial)

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target: Linux x86-64 `hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Windows (complete `.eh_frame` FDE extents, no LSDA, both newly registered):
  `0x3c07530..0x3c075f3` (195 B, relocation-qualified) and
  `0x3c087b0..0x3c08902` (338 B, **unmatched**: built 341 B, registered as
  `extent-mismatch` so it counts in the denominator without credit).
- Crate: `src/node115-risk-book-lookups` (MIT, `#![forbid(unsafe_code)]`), against the
  unmodified indexmap 2.10.0 vendor copies in `src/node115-risk-spot-hold-release/vendor`.
- Claim status: `0x3c07530` has 0 non-relocation differences and target-equal
  CFI rows. `0x3c087b0` is partial (one store-sinking difference, below).
  Names and types are inferences. No gate changes.

## Observations (binary)

1. `0x3c07530(out, self, id)` is the row lookup of the registered
   `0x3c068c0` (map at `self+0x90`, bucket `0xa0`, error `0x04`) that
   returns the f64 at `Row+0x70` in `[out+8]` on success.
2. `0x3c087b0(out, self, key)` looks `key` up in an `IndexMap<u64, u64>`
   at `self+0` (entries `+0x08`/`+0x10`, hasher `+0x38`/`+0x40`, core
   get_index_of `0x3ed2180`, value at bucket `+0x10`: the shape of the
   registered `0x3c048f0`, whose map sits at `self+0x48`). Unknown key: tag
   byte `[out+8] = 2`. Otherwise the id is looked up in the row map at
   `self+0x90` (error `0x04`, tag 3). If `Row+0x18 == key` it writes
   `[out] = id`, tag 0; if `Row+0x38 == key`, `[out] = id`, tag 1;
   otherwise error `0x02`, tag 3.
3. Neither has a rel32 call site. `0x3c07530` is reached through GOT
   `0x64e7e48` from `0x2c607e0`, `0x55dcf10` and `0x55dd690`;
   `0x3c087b0` through GOT `0x64e5a60` from 21 sites (`callers.py`).

## Inferences

- One struct holds `IndexMap<u64, u64>` at `+0` and `+0x48`, rows at
  `+0x90` and the `0x78`-bucket map at `+0xd8` of
  `../RE-007-node115-risk-indexmap-get-or-err`.
- `0x3c087b0` returns `Result<Option<(u64, Side)>, E>`: `Side` has two
  values (0, 1), `None` takes niche 2 and `Err` niche 3 with the u8 error at
  offset 0. Row fields `+0x18`/`+0x38` hold two keys that map back to the
  same id; what they are is unknown.
- The key and the id share one stack slot in the target. The rebuild gets that
  only when the first lookup is an inlined helper taking the key by value
  (`id_of`, the body of `0x3c048f0`).

## Remaining difference in 0x3c087b0 (`diff.sh`, archived in `offline.log`)

The committed form builds 102 instructions against the target's 101. The target
stores `id` once in a block shared by the `A` and `B` results, with the
tag in `al` (`xor eax,eax` / `mov al,1`). The rebuild stores `id` in each
branch. The other differences are register renaming (`rax`/`rcx`) that
follows from this. `scan.sh` records six source forms: direct
`ids.get` (360 B), the committed `id_of` with branches (341 B), three forms
that compute `side` first (346 B, which LLVM folds to `setne`), and
`(Side, u64)` tuples (353 B). None reproduces the target; `0x3c07530` matches
in every form.

## Reproduce

```
python3 research/work-items/RE-007-node115-risk-book-lookups/verify.py --rebuild --report
sh research/work-items/RE-007-node115-risk-book-lookups/scan.sh
sh research/work-items/RE-007-node115-risk-book-lookups/diff.sh
sh research/work-items/RE-007-node115-risk-book-lookups/cfi.sh | python3 research/work-items/RE-007-node115-risk-book-lookups/cfi_compare.py
python3 research/work-items/RE-007-node115-risk-book-lookups/callers.py 0x3c07530 0x3c087b0
cargo +1.95.0 test --manifest-path src/node115-risk-book-lookups/Cargo.toml --offline --locked
python3 research/work-items/RE-007-node115-risk-book-lookups/register.py
```
`callers.py` needs `work/index/node-115-fde.tsv` from `make fde-index`.
Nothing here runs the captured node.
