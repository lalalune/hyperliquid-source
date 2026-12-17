# RE-010 #3925: do the landed `AmountStore<4>::convert` and `ThirdAmounts::finish` match #115 on real bytes?

- Component ID: `vaults` (issue #3925). This validates the model landed in `040456a3b`, `4a49a3768` and
  `5ee5cffe9` (`src/node115-vault-weight-update/amount.rs`) for the extra term of the vault amount helper.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `d482f681c3c1ad1beb221400560fe52278ee8c5a` (origin/main). No reference source.
- Claim status: **observation**. Expected values come from interpreting #115 bytes. The Rust model is compared
  with them. The logical store views (`Tree`/`Ring`) are the model's own abstraction; both are tested.
  **Unresolved**: the dead `Err(2)` branch and the 128-bit-divisor path of `0x63efec0` are never reached.
- Scope included: `0x3694920` (649 bytes) alone. Also the third-store part of `0x44a9430` (895 bytes) with
  `0x369a210`, `0x3694920`, `0x63efec0`, the ring searches `0x4556410`, `0x455b7b0`, `0x4555250` and the held
  search `0x45584b0`, all run on real bytes. Hooked: base conversion slot `0x64e6d20`, the
  two address-map probes `0x4716be0`/`0x4716cc0`, `memcmp`, the lazy-default `Once`, and the overflow reporter
  `0x4524e40` (its location is recorded). Excluded: base conversion and the held-store fallback, which other
  packets of this lane validate.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-vault-extra-term-vectors/verify.py     # ~10 s, reproduces both outputs
RUSTUP_TOOLCHAIN=1.95.0 cargo test --offline --locked --manifest-path src/node115-vault-weight-update/Cargo.toml
RUSTUP_TOOLCHAIN=1.95.0 cargo test --offline --locked --release --manifest-path src/node115-vault-weight-update/Cargo.toml
bash research/work-items/RE-010-node115-vault-extra-term-vectors/rust_controls.sh   # output: rust-controls.log
(cd research/work-items/RE-010-node115-vault-extra-term-vectors && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, standard library plus `tools/x86_115.py` (shared offline interpreter); rustc/cargo 1.95.0, no
dependencies. `verify.py` checks the digest, FDE extents, relocations and 36 raw-byte witnesses. It runs both
case families on the real bytes. Without `--write` it must reproduce `records.json` and
`src/node115-vault-weight-update/tests/extra_term_vectors.tsv` byte for byte. That file is 1,161 rows, SHA-256
`08017a5c520c12078c9b6bb051872fdaf30f2f1958f3d4211e8524a55c962d8b`. The PRNG seed labels are kept from the
first draft of this harness. The target is never executed.

## Evidence

- 3,011 `0x3694920` cases (11 named boundaries plus seeded draws over tree and ring stores, missing reserves,
  missing user tokens, both sides). Outcomes: 1,290 nonzero Ok, 1,121 Ok(0), 492 `Err(9)`, 108 `Err(3)`.
  1,200 `0x44a9430` cases cover absent address rows, rows without token 0, token-0 errors, and token-0 Ok with
  and without overflow reports. All 4,211 results equal the independent Python rule list: 0 mismatches.
- Named boundaries include `floor_fits_ceil_overflows_down` = Ok(2^64-1) and `..._up` = `Err(3)` (same shares and
  index, sides differ), `exact_u64_max`, `one_over_u64`, `tiny_up` = 1 and `tiny_down` = 0.
- Byte patches of the real code, each changing results: side `xor` (407 cases), index displacement `0x50` (399),
  shares displacement `0` (400), scale byte (100), always floor (77), overflow code 4 (16), missing code 8 (63),
  caller store `0x50` (225), caller side 1 (173), caller ignores the error flag (50). Each of 21 alternative rule
  readings is refused by at least one case. Five further `0x44a9430` readings are equivalent by construction
  (refused by no case; listed in `records.json`, e.g. no presence test).
- Coverage: `0x3694920` 177/181 instructions reached. The four unreached are padding `0x36949b2` and the dead
  `Err(2)` branch `0x3694b87..0x3694b8d`. `0x369a210` 109/109. `0x63efec0` 22/67, the 64-bit-divisor path only.
- Binding (from `RE-010-node115-vault-move-core-callers`): all four move-core callers pass `ctx[2] = base+0x670`.
  So the factor store is the borrow-lend reserve map (`base+0x6c8`), word 15 is the supply index (`+0x78`), and
  the extra term is the vault's token-0 borrow-lend supply.

## Implementation and comparison

`src/node115-vault-weight-update/tests/extra_term_vectors.rs` (new; MIT) reads the vectors with `include_str!`.
It checks the landed model unchanged, with every row run against both `Tree` and `Ring` stores:

- `AmountStore<4>::convert(factors, token, side == 1)` against all 761 `bole` rows. Reserve words other than 11
  and 15 are poisoned.
- `ThirdAmounts::finish` against all 400 `amount` rows (absent row, key row, fallback pre-initialised or not). It
  checks the value and the ordered `AmountOverflow` reports (`0x6487460` = `UnsignedSum`, `0x648ba50` =
  `SignedTotal`).

Result: 2/2 tests pass in debug and release builds, and the crate's 14 unit tests still pass.

`rust_controls.sh` edits temporary copies of the crate. Each edit must build. Six must fail the vector tests:
factor word `11→12`, borrow rounds down, missing factor treated as zero, errors add 1, scale `1e12`, unsigned
overflow not reported. All six are detected. Two must pass: the unmodified copy, and removal of the membership
gate in `finish`. The gate removal is **equivalent** under the vectors. Without token 0, `convert` returns `Ok(0)`
or `MissingFactor`, and either contributes 0. The gate changes whether the call happens, not the value.

## Results and limitations

- Agreement: 761/761 `bole` rows and 400/400 `amount` rows (each × 2 store forms). Target-side: 4,211 cases, 0
  mismatches. Rust controls: 6/6 detected, 2/2 equivalent-or-clean stay green. No divergence found, so no
  model change.
- The vectors keep every named case plus every fourth `0x3694920` draw and every third `0x44a9430` draw, so the
  file stays under 0.6 MB. `records.json` covers all cases.
- Base conversion, the held store and the address hashing are hooked here, so they are not validated by this
  packet. Store layouts are logical; physical B-tree node shapes are exercised only on the target side.
- No progress gate is requested.

Next question: validate the full `0x44a9430` composition in `IndexedAmounts::amount` (landed in
`cea6006cd`..`fcb2b569f`) end to end. Run real bytes for base conversion (`0x3beb980`) and the address-map probes
(`0x4716be0`/`0x4716cc0`) instead of hooks.
