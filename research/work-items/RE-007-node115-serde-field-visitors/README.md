# RE-007-node115-serde-field-visitors: 44 serde field visitors, 30,523 bytes

- Components: risk, exchange, assets, abci, evm-rpc, foundation. Issue: #3916.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  Addresses are ELF virtual addresses.
- Claim status: observation for bytes, keys and bindings; inference for source form and for the types marked below. No gate change.

## Result

A field visitor turns a map key into a field number. 44 of them had no window. All now match a clean Rust build: no byte
differs outside the relocation fields, and 29,676 of 30,523 bytes are raw-equal. No operand was placed.

| Component | Type | Functions | Bytes |
| --- | --- | ---: | ---: |
| risk | `Clearinghouse` | 8 | 14,245 |
| risk | `UserStates` (inside `Clearinghouse`) | 8 | 5,119 |
| risk | `Oracle` | 5 | 1,365 |
| exchange | `Locus` | 5 | 2,790 |
| exchange | `ExchangeMisc` | 5 | 2,010 |
| assets | `SpotMeta`, `Aqav2TokenInfo` | 4 | 1,822 |
| abci | `HashSignatureTracker` | 5 | 1,275 |
| evm-rpc | `EvmRpcConfig` | 1 | 1,018 |
| evm-rpc, as dependency | `BlockOverrides` (alloy-rpc-types-eth) | 1 | 611 |
| foundation | `HotfixArgs` | 2 | 268 |

The 19 distinct bodies are in [harness/src/lib.rs](harness/src/lib.rs). Several targets are copies of one body from different codegen units.

## What the keys show

- The index order is the field order. `Clearinghouse` has 19 fields.
- Two keys with one index are serde aliases: `Oracle` accepts `r` and `ror`, `UserStates` accepts `asset_to_oi` and `asset_to_oi_szi`,
  `HashSignatureTracker` accepts `qrs` and `quorum_l1_hashes`. Which of the two is the field name is not visible here.
- Unknown keys are ignored in all of them; none uses `deny_unknown_fields`.

## Method

Each visitor is a pure function of a string. To find the keys, each one was emulated alone with marker bytes as input, and every
constant the code compares a marker with was tried in its place, so no list of names was assumed. That step only suggested the source.
The evidence is the comparison in `verify.py`, which does not use the emulator.

The two error types are stand-ins. Only their layout matters: `Ok` is tag 9 when the error has nine variants, as in `rmp_serde`, and tag 0 when it
has no spare value, as in `serde_json`. The functions ending in `_rmp` and `_json` are named after that.

`verify.py` binds all 213 relocations in the target: 166 constants by content, 30 jump tables entry by entry, 17 `bcmp` calls through the GOT.
It checks one call site per function and rejects 345 corrupted inputs. For 37 functions the caller also loads the type name. The other
7 (two `HotfixArgs`, `EvmRpcConfig`, `BlockOverrides`, three of `HashSignatureTracker`) are named from their key lists alone.
`UserStates` is given to risk because its decoder is called by the `Clearinghouse` decoder; the ownership tables leave that type open.

```sh
python3 research/work-items/RE-007-node115-serde-field-visitors/verify.py --rebuild
```

## Not matched

The `Oracle` byte-string visitors 0x184c520, 0x2fd2d50 and 0x4823ab0 (429 B each) have the same keys, but the build differs. They test
only the low 32 bits of the length and store the result through RDI without returning that pointer ([leads.log](leads.log)), so they are probably private
functions with another calling convention.

The eight visitors of `Exchange` also match this recipe. They are not registered here: another worker registered them first.
