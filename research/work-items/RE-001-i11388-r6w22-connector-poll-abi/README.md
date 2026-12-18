# RE-001 / #11388 / #3929: connector poll ABI and cleanup divergence

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: transport / private hyper fork. Base: `9228a69fa` (`origin/main`
at branch creation). All addresses below are ELF virtual addresses.
This is a bounded static observation packet, not a reconstructed connector.
No gates or registered comparison windows are changed.

## Question and result

Before trying to compile the override into hyper 0.14.16, can the two assigned
poll bodies use the same entry harness, and is their size difference in the
override branch? **Their entry pointer conventions differ.** A comparison
harness that passes the same pointer representation to both would be wrong:

| Observation | `0x15aeae0` | `0x16f6f90` |
| --- | --- | --- |
| Actual FDE extent | 3,820 bytes, ends `0x15af9cc` | 3,878 bytes, ends `0x16f7eb6` |
| Frame reservation | `0x348` | `0x308` |
| Future base | `rbx = rsi` at `0x15aeaf6` | `rbx = [rsi]` at `0x16f6fab` |
| Resume-state byte | `[rsi+0x319]` | `[rbx+0x319]` |
| Selected-address owner register | `r14` | `r13` |
| Override test | word at owner `+0x28`, compare with 2 | same |
| Override branch offset | `+0x15e` | `+0x15e` |
| First address-consumption block offset | `+0x28f` | `+0x28f` |

Both override branches reference the **same** format data (`0x44e4d0`), print
slot (`0x64e0ae8`), allocation slot (`0x64df480`), and allocation-error slot
(`0x64df490`). Both request 32 bytes, copy two 16-byte chunks, and set length
and capacity to one. Error arguments are alignment 4 and size 32. The two
resume-panic Location objects both resolve through real ELF relative
relocations to `z_forks/hyper-fork/src/client/connect/http.rs:558:85`.
These observations independently check the second assigned copy, extending
prior packets that concentrated on the first copy.

The full bodies share their first **336 instruction mnemonics**, but operands
already differ in the prologue. This is a diagnostic alignment, **not** 336
matched instructions. The first mnemonic divergence is at `0x15af203` versus
`0x16f76b3`, after the override/allocation path. Later cleanup differs:

- A passes future `+0x258` to `0x15ae1e0` at `0x15af22a`.
- B directly checks the byte at future `+0x284` (that is, `0x258+0x2c`).
  For tag zero it loads the dword at `+0x280` (`0x258+0x28`) and calls
  through `0x64dfe78`. For tag three it calls `0x16f3e80` with `+0x258`.
- A's out-of-line helper checks those same relative tag/payload offsets,
  and its zero-tag path also jumps through `0x64dfe78`. Its tag-three path
  calls different helpers. Their transitive behavior remains unresolved.

Inference: partial cleanup inlining and different wrapper context contribute
to the 58-byte extent difference. This does **not** establish that inlining
alone explains the complete difference, identify the precise Rust wrapper
types, or prove cleanup/helper equivalence. The extra pointer indirection is
observed; naming it `Pin` or a particular `Future` implementation is unproven.

## Source-backed comparison blocker

The assigned repository contains hyper 0.14.16 build manifests and prior
compiled census packets, but no hyper 0.14.16 source tree or archive. A
repository-local recursive filename search found zero paths containing
`hyper-0.14.16` or ending in `/connect/http.rs`. The upstream source download
and access to caches outside this repository are not authorized. No candidate
was fabricated from prior prose, and no external cache was accessed.
Consequently there is **no new source build or compiled comparison** here:
raw-equal, normalized-only and source-qualified whole functions are all zero
out of these two target functions (7,698 bytes). No masks are applied.

Next step: supply licensed hyper 0.14.16 sources and the offline dependency
closure inside the assigned checkout. Build the established override with
separate direct-future and pointer-wrapper poll entrypoints; compare complete
FDE extents, then resolve the differing formatter and cleanup call targets.

## Reproduce and evidence

From repository root:

```sh
python3 research/work-items/RE-001-i11388-r6w22-connector-poll-abi/replay.py
(cd research/work-items/RE-001-i11388-r6w22-connector-poll-abi && sha256sum -c MANIFEST.sha256)
```

`replay.py` authenticates the entire target, validates actual FDE headers and
their CIE encoding, decodes both complete bodies with Capstone, checks the
entry conventions and override instructions, and rejects eight one-byte
mutations of the tag, allocation size, selected count, and error size.
The controls test the static assertions; they are not behavior execution.
It compares freshly derived `measurements.json` and `raw.txt` with committed
results. `--write` is an explicit evidence-regeneration mode.

`measurements.json` includes complete-body hashes, instruction counts, FDE
and LSDA coordinates, all RIP-relative references and direct calls, the full
mnemonic-alignment differences, controls, and parser versions. `raw.txt`
retains bytes/disassembly for the initial 655 bytes of each body, differing
cleanup blocks, and the two relevant cleanup helpers. Whole-body hashes and
references cover more than the intentionally compact printed disassembly.
No decompiler or captured-code execution is used.

Prior leads (not inherited proofs):
`RE-002-i3929-hyper-fork-patch-emulation`,
`RE-002-node115-private-forks-patch-analysis`, and
`RE-002-node115-dep-forks-hyper-fork-proof`.
New code and documentation: MIT, repository license.

## Validation

`make doctor`, `make verify`, `make reproduce`, and the default replay passed.
Ghidra is unavailable (informational); this packet uses Capstone and pyelftools.
Compiler identity was inspected but no build was run. Exact commands, versions,
and reviewed commit IDs are in `checks.json`. The final fetch advanced
`origin/main` to `64564708bab3fe3c5bb8cc6cc329f8e61086ec6f`; none of the
changed paths contained hyper, and the target and cited prior packets were
unchanged. The branch was not merged, rebased or switched again. Full suite
and catalogue checks remain assigned to the coordinator.
