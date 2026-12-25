# RE-002 #11364 / #3925 · Vaults unwind: nine windows of five newer vaults harnesses (partial)

- **Component**: `vaults` (issue 3925); unwind records are tracked across components in issue 11364.
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`; each owning packet's Cargo harness built with the flags of its
  `rebuild.sh` (`--release --offline --locked`, `CARGO_INCREMENTAL=0`,
  `RUSTFLAGS="-Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all"`; the linked binary is never run).
- **Claim**: **partial**. Nine vaults windows that no committed ledger gave an unwind verdict now have machine-checked rows:
  eight `equal` (660 FDE bytes, 326 LSDA bytes) and one `padding` (`0x2c3c800`, 84 FDE bytes, 69 LSDA bytes). No byte
  window, owner or gate changes.
- **Static only**: the #115 binary is parsed and never executed.

## Question

The packets RE-001-i3925-vaults-create-vault, -staking-deposit, -withdraw3, -mode-order and -create-address-entry landed
after the [vaults unwind sweep](../RE-002-i11364-unwind-sweep-vaults/README.md) ran, so their windows have no unwind
verdict. Do their harness builds reproduce the #115 `.eh_frame` records and LSDAs?

## Method

`verify.py --build` builds the five harnesses into a temporary directory and passes each build's post-ThinLTO ELF objects
(`release/deps/*.rcgu.o`, `no-opt` and bitcode files left out) to `Ledger.add_objects` of
[RE-002-node115-unwind-comparison](../RE-002-node115-unwind-comparison/README.md). A compiled body binds only when it equals
the #115 window outside relocation fields. For each window it requires the bound symbol to be the expected function and its
size to equal the #115 FDE range, and stores the compiled record (range, CFA program, CIE, personality, LSDA, type table) in
`records.jsonl`. Without options `verify.py` rechecks offline that each stored record has the row's digest, that
`unwind.cause(compiled, #115 record)` is the stated verdict, that the row names the owning packet, and that the window is a
registered vaults FDE window; then it runs six negative controls. `imports.py` prints the verdict `tools/unwind_registry.py`
imports for each window (it re-authenticates every `equal` digest against #115). The script is the one of
[RE-002-i11364-unwind-sweep-vaults-state-writers](../RE-002-i11364-unwind-sweep-vaults-state-writers/README.md) with these
builds and windows.

## Result (`results.tsv`, `records.jsonl`, `summary.json`, `offline.log`)

| Window | Bytes | Owner packet (RE-001-i3925-vaults-) | Compiled function | FDE B | LSDA B | Verdict |
| --- | ---: | --- | --- | ---: | ---: | --- |
| `0x2bdd3b0` | 1,794 | create-vault | `i3925cv::a::state::State::create_vault` | 84 | 77 | `equal` |
| `0x54a45a0` | 1,794 | create-vault | `i3925cw::a::state::State::create_vault` | 84 | 77 | `equal` |
| `0x54a4cb0` | 1,794 | create-vault | `i3925cv::a::state::State::create_vault` (same as `0x2bdd3b0`) | 84 | 77 | `equal` |
| `0x2c3c800` | 891 | create-vault | `i3925cv::a::state::State::with` | 84 | 69 | `padding` |
| `0x5597270` | 1,062 | staking-deposit | `i3925sw::staking_deposit` | 84 | 32 | `equal` |
| `0x55976a0` | 946 | staking-deposit | `i3925sv::staking_deposit` | 84 | 32 | `equal` |
| `0x5597a60` | 1,498 | withdraw3 | `i3925ww::withdraw` | 80 | 0 | `equal` |
| `0x55983f0` | 1,272 | mode-order | `i3925mv::place` | 76 | 0 | `equal` |
| `0x46dba10` | 399 | create-address-entry | `i3925ca::vault_address` | 84 | 31 | `equal` |

- `0x2c3c800`: range, CIE, personality and LSDA equal; the compiled CFA program has 72 bytes against 68 in #115 and is equal
  once trailing `DW_CFA_nop` bytes are trimmed (the padding rule of compare.py).
- The builds also bind windows of other components (`bound` in the BUILD line of `offline.log`). They are not reported or
  credited here.
- Negative controls (all rejected, `offline.log`): altered row digest, one flipped CFA program byte, compiled range off by one,
  row moved to a neighbouring start, row dropped, duplicated row.
- Two builds gave byte-identical `results.tsv`, `records.jsonl` and `summary.json`.

## Observations, inferences, unknowns

- Observation: eight compiled records equal #115 in every compared field; the ninth differs only in trailing CFA padding.
- Inference: the padding length depends on the FDE's place in its object's `.eh_frame` (harness codegen-unit layout), not
  on the function's code. Not tested by changing the layout.
- Unknown: whole-section `.eh_frame` placement; only records are compared.

## Reproduce

```sh
P=research/work-items/RE-002-i11364-unwind-sweep-vaults-harness-wave2
python3 -B $P/verify.py
python3 -B $P/imports.py
python3 -B $P/verify.py --build
python3 tools/run_tests.py --only tests/test_unwind_sweep_vaults_harness_wave2_3925_115.py
```

The first two commands need no compiler; the third needs `rustc +1.95.0` and the vendored crates (about five minutes).
