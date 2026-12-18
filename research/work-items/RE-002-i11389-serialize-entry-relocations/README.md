# RE-002 #11389 · `spotAssetCtxs` map-entry types and relocation closure

- Component: `foundation` for the generic body; direct caller/value ownership is `info-api`.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `375aeb7a680b955d7e2fa2a18e270c2dd7e7dec9`. This is a separate follow-up to PR #11480, not a rewrite of that branch.
- Claim status: addresses, instructions, data and xrefs are observations. Rust generic names are inferences from the ABI, direct callees and field literals.
- Scope: only `SerializeMap::serialize_entry` at `0x2ebb420..0x2ebb6a8`, its 648-byte sibling, its direct field wrapper/caller, and the value-element serializer. No broad decompilation, registry edit, gate change or captured execution.

## Result

The binary-backed specialization is:

```text
serde_core::ser::SerializeMap::serialize_entry<str, Vec<SpotAssetCtxApi>>
```

Its caller writes the key `spotAssetCtxs`. The complete direct chain is:

```text
parent 0x2f13180..0x2f134a9
  call 0x2f133d7 -> wrapper 0x2f16040..0x2f16077
  tail jump 0x2f16054 -> target 0x2ebb420..0x2ebb6a8
```

The parent loads the value length from `+0x1c0`, passes `+0x1b0` as the value, and skips the field when the length is zero. The wrapper moves the value from `RSI` to `RCX`, loads the 13-byte key at `0x6441b9` into `RSI`/`EDX`, and tail-jumps to the target. A raw `.text` scan finds exactly one direct call/jump edge to the target and one to the wrapper. No `R_X86_64_RELATIVE` addend names the target.

The target reads the value data pointer and length at `+8/+16`, emits a JSON array, advances by `0x58` (88) bytes per element, and calls `0x2ed7f30` for the first and later elements. That destination is the exact registered `SpotAssetCtxApi::serialize` FDE `0x2ed7f30..0x2ed8120`. Its seven directly checked field literals are `prevDayPx`, `dayNtlVlm`, `markPx`, `midPx`, `circulatingSupply`, `totalSupply`, and `dayBaseVlm`. The key call reaches the registered `serde_json::ser::format_escaped_str_contents` FDE. These facts distinguish `str` and `Vec<SpotAssetCtxApi>` from the sibling's types; machine-code equality alone does not.

## All 13 relocation destinations

Offsets are relative to `0x2ebb420`; all fields are four bytes with addend `-4`. `kind 4` is `R_X86_64_PLT32`, `kind 2` is `R_X86_64_PC32`, and `kind 9` is `R_X86_64_GOTPCREL`.

| Offset | Destination | Role and validated identity |
|---:|---:|---|
| 103 | `0x2ecabd0` | Key string escaping; registered `serde_json::ser::format_escaped_str_contents`, FDE end `0x2ecadf8` |
| 221 | `0x2ed7f30` | First value-element call; registered `SpotAssetCtxApi::serialize`, FDE end `0x2ed8120` |
| 295 | `0x2ed7f30` | Later value-element call; same serializer |
| 334 | `0x2ef3770` | Reserve comma in element loop; registered `RawVecInner<A>::reserve::do_reserve_and_handle`, FDE end `0x2ef37fe` |
| 392 | `0x640901` | 40 direct `.rodata` bytes: `internal error: entered unreachable code` |
| 399 | `0x6460c08` | Relocated panic `Location`: `/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs:641:42` |
| 410 | `0x1680e60` | `core::panicking::panic`; GOT slot `0x64df730`, FDE end `0x1680e72` |
| 443 | `0x2ef3770` | Reserve opening key quote; same allocation helper |
| 482 | `0x2ef3770` | Reserve closing key quote; same allocation helper |
| 515 | `0x2ef3770` | Reserve colon; same allocation helper |
| 548 | `0x2ef3770` | Reserve opening value bracket; same allocation helper |
| 593 | `0x2ef3770` | Reserve initial comma; same allocation helper |
| 635 | `0x2ef3770` | Reserve closing value bracket; same allocation helper |

Only offset 410 resolves to the same address in the target and sibling. The other 12 unequal destinations are now resolved rather than treated as evidence of different generic bodies. `records.json` retains every sibling destination and the observation/identity basis for each row.

## Sibling source and comparison boundary

The independently compiled source body remains offset 18,227 of `RE-008-node115-staking-record-writers/bodies.bin`, SHA-256 `0834b9b6674bad9e1d00f5dc6d9f23a959794bbc38036e0b56ca21b1d0591089`. All 596 non-relocation bytes match both target and sibling; the target has 607/648 coincidentally raw-equal bytes. Target and sibling body hashes are respectively `3f1f397b60a2d2e22e5fb1196b07af447428e5d1992ecfa4810a0b9a69f9cbae` and `81bd005fba68a051f07b638eda3709258f92107f42c03f0b86f3cf555e5202f7`.

The sibling is **not** the target's type. Both of its value-element references name the staking harness's `ValidatorProfile::serialize`; it is the `Uses<ValidatorProfile>` `sixth: Vec<ValidatorProfile>` shape. This packet does not change the sibling-body comparison or assign the sibling's types to the target.

## Replay and controls

From repository root on Linux, with Python 3.12.3 and Capstone 5.0.7:

```sh
p=research/work-items/RE-002-i11389-serialize-entry-relocations
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`verify.py --record` regenerates `records.json` and `disassembly.txt`. It authenticates the full target hash; checks exact FDE bounds and body hashes; resolves every direct/GOT/data destination; decodes the panic `Location`; checks the caller chain, value layout and element field literals; and repeats only the two raw direct-edge scans needed for this question. The disassembly is limited to the five relevant FDEs. GNU objdump 2.42 was also used for the initial bounded inspection; it is not required by the replay.

The replay rejects nine corruptions: changed key length, element stride, element callee, target body, key literal, removed relocation, changed destination, changed value type, and changed caller. `offline.log` records the actual Linux replay and repository checks.

## Limitations

No new Rust implementation or byte-equivalence credit is claimed. This packet resolves the requested generic key/value types and all 13 destinations, but does not attempt whole-parent source reconstruction, complete helper/data/vtable closure, exception-table equality, wire-behavior execution, or whole-node equivalence. The captured node was read only as bytes; no node networking, keys, signing, provider probing, or paid dataset access occurred.

Next bounded question: reconstruct the parent declaration and the 88-byte `SpotAssetCtxApi` layout only where the existing field offsets and direct serializers establish them.
