# RE-002-i3929-reth-chainspec-emulation

Live `tools/x86_115.py` differential machine-code emulation of **`z_forks/reth-chainspec` `ChainSpecBuilder::build`** (`0x5bccf90..0x5bcd9e5`, `2,645 B`, `src/spec.rs:1220:36` & `1222:31` — the sole Location-FDE of `z_forks/reth-chainspec`) in Linux x86-64 `hl-node #115` for GitHub Issue `#3929` (`RR-02`).

- **Target artifact:** `artifacts/node/115/hl-node` (105,896,032 B, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, never executed)
- **Method:** Static ELF authentication + live `tools/x86_115.py` interpretation of `0x5bccf90` (0 external `crates.io` dependencies).

## Verified Semantics of `ChainSpecBuilder::build` (`0x5bccf90`)

1. **`"Paris"` TTD extraction (`0x5bccfb8..0x5bcd0e9`):** Searches `self.hardforks.map` (`BTreeMap<&'static str, ForkCondition>` at `0x398(%rsi)`) for `"Paris"` (`0x45a5af`, len 5). Extracts `paris_block_and_final_difficulty = Some((activation_block_number, total_difficulty: U256))` if and only if `"Paris"` is present with `ForkCondition::TTD` (`tag == 0` `TTD(None)` or `tag == 1` `TTD(Some)`); returns `None` when absent or `Block`/`Timestamp`/`Never`/`tag6`.
2. **Required `genesis` check (`0x5bcd0f0..0x5bcd105`):** Compares `self.genesis` (`0x000(%rsi)`) against the 16-byte `Option<Genesis>::None` niche at `.rodata 0x452990` (`02 00 ... 00`); panics via `0x64df770` with `"The genesis is required"` (`0x940a8c`, len 23, `Location 0x64be3f8` `z_forks/reth-chainspec/src/spec.rs:1220:36`).
3. **Required `chain` check (`0x5bcd139..0x5bcd140`):** Checks `cmpl $2, 0x370(%rsi)`; panics via `0x64df770` with `"The chain is required"` (`0x940aa3`, len 21, `Location 0x64be410` `z_forks/reth-chainspec/src/spec.rs:1222:31`).
4. **Genesis header handoff (`0x5bcd154..0x5bcd167`):** Copies the 880-byte `Genesis`, preserves `Chain` (`0x20..0x30(%rsp)`) and Paris TTD state (`(%rsp)`, `%r13`, `0x40..0x60(%rsp)`), and calls `make_genesis_header` (`0x64ec230 -> 0x5bcd9f0`).

## Verification & Negative Controls

- **18/18 live emulated `#115` differential vectors match** (`vectors.tsv`).
- **6/6 single-byte `#115` `.text` mutation controls** alter observed outputs (`0x5bccfc3`, `0x5bcd026`, `0x5bcd0b7`, `0x5bcd106`, `0x5bcd13f`, `0x5bcd141`).
- Together with `RE-002-i3929-zforks-behavior-emulation`, `RE-002-i3929-zforks-byte-matches-wave5`, `RE-002-i3929-zforks-byte-matches-wave6`, and `RE-002-i3929-hyper-fork-patch-emulation`, **4/4 `reth-*` private forks** and **`hyper-fork`'s `+31`-line patch** now have live `#115` differential machine-code verification.

## Reproduce

```sh
python3 research/work-items/RE-002-i3929-reth-chainspec-emulation/emulate.py
python3 -m unittest -v tests/test_reth_chainspec_emulation_115.py
```
