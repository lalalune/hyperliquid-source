# RE-001 #11364 / #3929: six EVM visitor unwind records

Component: `evm` only. Target: Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Bounded question: do the previously registered EVM transaction-type and
precompile-outcome string visitors have the same unwind records as fresh
Rust compiler output? This adds unwind measurements for six existing code
windows, not new code coverage or a component gate.

Source checkout: `f008455cfb379bf4ae4ff888d0f40334af3ffbbe`.
Latest fetched main checked: `0950eb3690130d187e3066a11819e5fa925b8080`.
[checkout.json](checkout.json) records an empty diff for all selected source,
parser and registry inputs. Its bounded search of unwind/LSDA packets found
no selected address; this is not a claim that all prior research was indexed.
One overlapping fetch failed to update origin/main because another fetch
advanced it; the sequential retry in [fetch.log](fetch.log) succeeded.
No prior commit or existing file was changed.

## Reproduce

Run from repository root on Linux x86-64 with installed rustc 1.95.0:

```sh
p=research/work-items/RE-001-i11364-w33-evm-visitor-unwind
python3 -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Default replay compiles the existing MIT independent reconstruction
`src/node115-first-party-byte-census/src/lib.rs` twice, sequentially, into
temporary directories inside this packet, then deletes those build outputs.
It compares new results with committed measurements; `--write` regenerates
the measurements. It does not execute the captured node or the compiled object.
No Cargo fetch, network, signing, services or external dependency build is used.

Exact compiler command, object digest, input hashes and versions are in
[measurements.json](measurements.json). The flags are
`rustc +1.95.0 --edition=2021 --crate-type=rlib
--crate-name=node115_first_party_byte_census -C opt-level=3
-C overflow-checks=yes --emit=obj
src/node115-first-party-byte-census/src/lib.rs -o <temporary>/census.o`.
Compiler: rustc 1.95.0 (59807616e 2026-04-14); Python 3.12.3;
GNU Binutils readelf 2.42. Reused readers are hash-bound to the existing
bincode unwind packet and cross-CGU object reader; no shared tooling was edited.

## Evidence

| Visitor | Target ELF VA | Body bytes | Target FDE VA |
| --- | --- | ---: | --- |
| EvmTxType RMP | 0x22dc290 | 181 | 0xcf9bcc |
| EvmTxType JSON | 0x22dde20 | 203 | 0xcf9d08 |
| ReadPrecompileOutcomeName RMP | 0x2692a20 | 161 | 0xd3f27c |
| EvmTxType RMP | 0x44458a0 | 181 | 0xeba858 |
| EvmTxType JSON | 0x4445960 | 203 | 0xeba874 |
| EvmTxType RMP | 0x5ae3fc0 | 181 | 0xfcb8a4 |

These six target FDEs bind to three distinct compiled function sections,
covering 1,110 existing code bytes. Each compiled symbol must span its entire
section and match the registered prior compiler-body digest. Target body
digests must match the current `fp-evm.json` registry. Code comparisons
exclude only actual four-byte PC32/PLT32/GOTPCREL relocation fields with
addend -4, retained individually with symbols and offsets. Every other byte
matches. This packet does not resolve those code relocation destinations.

Each object FDE is selected through its PC32 relocation to that exact
function section, with symbol value plus addend zero. Its CIE back-pointer
is resolved and compared with the target CIE. Target FDEs are located from
the authenticated ELF; the .eh_frame_hdr entry must point to each selected
FDE. Raw CIE/FDE hex, all differing offsets, file offsets, section offsets,
symbol names and relocation bindings are retained in measurements.json.

| Comparison | Result |
| --- | ---: |
| Raw object code equal to target, before relocation | 0/6 |
| Code equal outside compiler-recorded relocations | 6/6 |
| Raw FDE record equal | 0/6 |
| FDE equal after placement normalization | 6/6 |
| FDE address range equals full code extent | 6/6 |
| Augmentation length, CFI program and padding byte-equal | 6/6 |
| Complete CIE byte-equal | 6/6 |
| .eh_frame_hdr binding valid | 6/6 |
| Two independent object builds identical | 2/2 builds |
| Negative controls rejected | 36/36 |

There are 168 target FDE bytes (six 28-byte records), with 42 differing raw
bytes across object/target pairs. Every pair differs at offsets
4, 5, 6, 8, 9, 10, 11. Normalization zeros only bytes [4,8), the
CIE back-pointer, and [8,12), the relocated pc_begin. These are independently
bound as described above. Record length, range, augmentation, the complete
CFI program and padding remain unmasked. Thus the raw discrepancies are
record/code placement differences, not different call-frame programs.

All six target records share the 24-byte CIE at VA `0xca6ed8`, which matches
the object CIE byte for byte. Its version-1 `zR` augmentation specifies
pcrel sdata4 FDE addresses, code alignment 1, data alignment -8 and return
register 16. There is no personality or LSDA augmentation on either side.
This is observed absence for these six records, not an unmeasured LSDA match.

## Checks and limitations

[offline.log](offline.log) preserves initial compilation/comparison output;
[replay-check.log](replay-check.log) preserves the default replay.
Each window rejects mutations to record length, range, CFI, CIE data alignment,
an unmasked code opcode and the code extent. Unwind equality alone cannot
distinguish copy-family twins, which is why every body and relocation binding
is checked separately.

`make doctor > work/w33-doctor.log 2>&1` passed with analysis_ready=true;
exact_rebuild_ready=false remains the repository-wide status. Optional Ghidra
was unavailable and was not used. `make verify > work/w33-verify.log 2>&1`
passed, including 39 imports and 9,657 existing packet manifests.
[checks.json](checks.json) retains compact check results and log hashes.
Full suite/catalogue checks are assigned to the coordinator. No inventory
or literal analysis was changed or interpreted, so make reproduce was not run.

Observation: fresh compiler output reproduces the selected code outside
relocations and reproduces the selected unwind content under the precise
placement normalization. Inference: matching stack-frame code explains the
matching CFI; no original compiler flags are proved by this match.
The existing Rust harness has stand-in error constructors. Their behavior,
external call targets, constant/data placement, landing pads in other visitors,
vtable closure and whole-ELF equivalence remain outside this result. There
is no first-party implementation percentage or issue-closing claim.

Next bounded question: rebuild the EVM byte-slice visitors with owned lossy
UTF-8 cleanup, whose LSDA records can test cleanup structure beyond these
string visitors. No such implementation is asserted here.
