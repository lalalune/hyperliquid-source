# RE-012: node115 CLI parser calls from the entry callback

This packet closes one static call-chain gap between the node #115 entry callback and the existing CLI parser evidence. It shows that the callback reaches an executor which calls the CLI builder and config extractor through relocated slots, and that the config extractor calls the selected-command extractor. It does not map a command choice to a service, file write, or persistent effect.

- Component: `node-runtime`; task: `RE-012`.
- Bounded question: does the entry callback's selected executor path statically invoke the already studied CLI parsing helpers?
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Coordinates: linked ELF virtual addresses before load bias.
- Source/reference revisions: repository `0781ce04826eeefd89fe336cb8ea073be0c1de30`; no external source was used.
- Provider/model/client: OpenAI / GPT-6 / Codex CLI 0.167.0.

## Observations

The unwind-described interval at `0x2cd8370..0x2cd83af` contains a direct call at `0x2cd83a2` to `0x2ae1690`. The interval at `0x2ae1690..0x2ae27b2` contains a direct call at `0x2ae1a47` to `0x2ae41e0`.

Within `0x2ae41e0..0x2ae6d66`, calls at `0x2ae42f5` and `0x2ae437a` use RIP-relative indirect slots `0x64e73c0` and `0x64e73c8`. Their `.rela.dyn` records have type 8 (`R_X86_64_RELATIVE`) and addends `0x564d700` (the CLI builder) and `0x564cce0` (the config extractor), respectively. The config extractor interval `0x564cce0..0x564cf36` calls through slot `0x64ebcb0`; its type-8 relative relocation has addend `0x5654bf0`, the selected-command extractor.

The executor loads byte `+0x21a` and indexes relative words starting at `0x6040e4`. A second dispatcher explicitly forms base `0x60411c` and jumps relative to that address. The distance between the bases is 56 bytes, or **14 resume entries**. The earlier verifier consumed the next two words as resume entries 14 and 15. Against their actual command base those words select `0x2ae45b7` and `0x2ae5421`. Rebasing the first against the resume base instead yields `0x2ae457f`, the last immediate byte of the five-byte `mov edx,7` at `0x2ae457b`. The [command-target packet](../RE-012-node115-cli-command-target-table/README.md) establishes the separate command selector.

For every resume state from 3 through 13 the entry derives an inner-poller pointer from RBX, invokes a direct callee, and tests AL. A nonzero result sets AL to one and CL to the same state number, then jumps to the shared store at `0x2ae5e5d`. The verifier checks all eleven code paths and the offsets and callees below.

| Resume state(s) | Inner object offset | Direct poll callee |
| --- | --- | --- |
| 3, 4 | `+0x220` | `0x2aeaef0` |
| 5 | `+0x2d0` | `0x2ae7fd0` |
| 6, 7, 8 | `+0x2b8` | `0x2ae7fd0` |
| 9 | `+0x238` | `0x2a90a50` |
| 10 | `+0x240` | `0x2ae6d70` |
| 11 | `+0x278` | `0x2ae6d70` |
| 12 | `+0x220` | `0x2ae7fd0` |
| 13 | `+0x400` | `0x2ae7fd0` |

The normal exit persists state 1 with AL zero. Four direct stores persist state 2 on unwind paths. Entry 0 leads to setup. This observation identifies the physical table boundary and the selected return paths. It does not assert a bounds check at the indirect jump, exclude aliased writers outside these paths, or establish when runtime scheduling selects a state. Earlier packets cover [selected exit stores](../RE-012-node115-cli-executor-state-byte/README.md), [states 3 and 4](../RE-012-node115-cli-poller-resume-state/README.md) and the [entry callback](../RE-017-entry-checkpoint-115/transfers.tsv).

FDE extents are unwind records, not proof of source-function boundaries. These call and relocation observations establish static references only; they do not prove runtime reachability, command-specific service startup, file I/O, or persistence. The captured binary was never executed or emulated.

## Reproduction

From the repository root, run:

```sh
python3 research/work-items/RE-012-node115-cli-execution-dispatch/verify.py
```

The verifier authenticates the pinned artifact, recomputes the five selected FDE extents from `.eh_frame`, checks each direct/indirect call encoding and target, resolves the three relative relocations, validates the adjacent table bases, the 14 resume entries and all eleven conditional re-entry arms, and asserts a negative control that rejects an incorrect direct-call target.

Validation recorded for this packet:

- `make doctor`
- `make verify`
- `make test`
- `make catalogue-check`
- `python3 research/work-items/RE-012-node115-cli-execution-dispatch/verify.py`

Actual results are reported in the pull request; no hosted CI result is claimed here.

### Boundary correction reproduction (December 2026)

On source baseline `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`, the verifier above prints `16 dispatch entries`. With the same artifact and command, the corrected verifier prints `14 resume entries, 11 poll/return/state-store paths, 4 direct unwind stores`. This is a static comparison on a read-only copy of the Linux ELF. The observed behavior of any invoked helper after its zero-return branch remains outside this comparison.

## Inference and remaining work

The entry callback's path reaches code that invokes the CLI builder and config extractor, and the extractor reaches the selected-command parser. The identity of the caller's input structure, the mapping from selected command to executor dispatch byte, downstream effects, and all command-specific startup behavior remain open. This partial result does not advance a component completion gate.
