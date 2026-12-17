# RE-008-alt-chain-diagnostics • #115 Serde error descriptions

For consensus, staking and EVM (#3926, #3928, #3918), can we replace
length-only and unlinked candidates with the actual diagnostic strings
and place every reference? Baseline 5f654c077e40aeffc077e73d88bd349e59e6fe55.
Linux x86-64 hl-node #115 at artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are unrebased ELF VAs. Static analysis only.

## Evidence

The byte, debug wave 1 and wave 4 first-party censuses supply the intervals
and description labels. The previous symbol can be misleading. For example
the wave 4 object at 0x2c7d1d0 names consensus_expecting_validator while
its label and the resolved string identify struct CValidatorState.
Following RE-001-node115-visitor-diagnostics, the new Rust probe uses
100 distinct zero-sized visitors and vendored serde_core 1.0.229.
The recovered behavior is one write of a fixed description with the
writer's result passed through. The 25-byte Expected::fmt methods load
the writer and its vtable from RSI and tail-dispatch through slot +24.
The visitor's own 32-byte table has a null drop pointer, size zero,
alignment one and a relocated method pointer at +24.

The replay checks each STT_FUNC against the original unlinked body hash
and the native .eh_frame range. It derives the literal from the compiler
PC32 relocation at +14, addend -4. Before reading any native method,
it searches .rodata for that literal, excluding longer names and element
count messages. The filters are specific to this corpus. For example
`struct CValidatorStake` immediately followed by `struct` also looks like
a plural prefix. For three copies, the hypothesis pairs increasing method
and literal VAs. The six ValidatorState methods instead use the nearest
Staking or EpochDelegation sibling in code and select the corresponding
nearest literal in data. These are layout inferences, tested against the
entire method. The replay verifies every relative reference to each
method in .data.rel.ro against the object vtable header.

| Component | New exact methods | Bytes compared | Raw byte gain | Vtables |
| --- | ---: | ---: | ---: | ---: |
| consensus | 46 | 1,150 | 183 | 113 |
| staking | 162 | 4,050 | 647 | 250 |
| evm | 81 | 2,025 | 324 | 118 |

All 289 complete methods went from one masked field each to raw equality
with zero masks. linked.bin contains the compiled methods after applying
S + A - P. records.json retains each previous difference, competing VA,
vtable and output hash. The registry preserves every prior candidate.
All 54 alternate copy assignments, 289 shifted destinations and 289
opcode mutations fail equality. No new extent or gate. The message
alone cannot establish field layouts or full decoder behavior. Next
check the adjacent field-name dispatch and jump tables.

## Offline replay

Python 3.12.3, rustc 1.95.0 (59807616e), Linux x86-64. Cargo release
uses ThinLTO, one codegen unit, opt-level 3 and overflow checks. The
write pass compares two fresh sets of methods, literals and headers.
From the repository root use the following commands. Omit the write
pass for read-only verification.

```sh
export PYTHONDONTWRITEBYTECODE=1 CARGO_TARGET_DIR=$PWD/work/target-consensus-evm-alt
p=research/work-items/RE-008-alt-chain-diagnostics
cargo +1.95.0 test --offline --locked --manifest-path src/node115-alt-chain-visitors/Cargo.toml
python3 "$p/replay.py" --write
python3 -m unittest -v tests/test_alt_chain_diagnostics_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
