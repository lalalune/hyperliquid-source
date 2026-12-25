# RE-002 #11389: alloy-trie 0.9.5 `ProofRetainer::maybe_track_nontarget` of node #115 (0x43155c0)

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Attribution: dependency-tagged (`vendored-crates:alloy-trie`), not first-party credit. Unmodified crates.io sources.
- Result: one new node115 window, `0x43155c0..0x43156b1` (241 bytes, the complete `.eh_frame` FDE), relocation-qualified,
  229/241 raw-equal. The three relocation fields are GOT loads of `nybbles::nibbles::SLICE_MASKS`,
  `AddedRemovedKeys::get_removed_mask` and `AddedRemovedKeysTracking::track_nontarget`; their values come from the
  compiler relocation records, not from node #115.

## What changed against RE-002-i11389-alloy-trie-root

Same harness source (`harness/src/main.rs`, `Cargo.toml`: codegen-units = 2, ThinLTO, rustc 1.95.0, jemalloc). Only the
lockfile differs: ruint 1.21.1 -> 1.20.0, bytes 1.12.2 -> 1.11.1, smallvec 1.16.6 -> 1.13.2.

- ruint: `ruint_fit.py` scores every cached ruint release against the 32 `z_vendor/ruint` panic `Location` records of
  node #115 with the rules of `RE-002-node115-data-objects/versions.py`. Only 1.20.0 fits all 32 (1.20.1: 26, 1.19.0: 21,
  1.18.0: 19, 1.21.1: 16). The older `versions.tsv` named no release because 1.19.0 and 1.20.0 were not unpacked in the
  cache when it was written.
- bytes 1.11.1 and smallvec 1.13.2 are the releases `versions.tsv` names for node #115.
- Effect: with ruint 1.21.1 the four-limb AND of the nibble mask is SSE-vectorised and the function is 219 bytes (control
  in `offline.log`: no 241-byte body); with 1.20.0 it is scalar and 241 bytes, as in node #115.

## Reproduce

```sh
sh build.sh A; sh build.sh B
python3 -B census.py --generate A/x86_64-unknown-linux-gnu/release/deps B/x86_64-unknown-linux-gnu/release/deps
python3 -B census.py --rebuild B/x86_64-unknown-linux-gnu/release/deps
python3 -B census.py
python3 -B ruint_fit.py
python3 -m unittest tests.test_dep_alloy_trie_retainer_115
```

The third command recomputes every result from bodies.bin and the target; ruint_fit.py needs the ruint releases unpacked
in the local cargo cache. `offline.log` holds the commands and outputs, including the 1.21.1 control and a diagnostic
ruint sweep.

## Observations, inferences, unknowns

- Observed: FDE extent, 229/241 raw-equal bytes with every byte outside the three relocation fields equal, the
  32-position ruint fit, and the 219-byte control body.
- Inferred: node #115 vendors ruint 1.20.0 (the only cached release that fits every position).
- Not closed: the callers `HashBuilder::update` (0x430d990, 25,942 B; this harness gives 26,783 B) and
  `retain_unchecked` (0x4315280, 825 B; harness 967 B) still differ, so this packet claims only the one window.
