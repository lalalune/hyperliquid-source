# RE-010 #3924: partial action 11 timed/recording wrapper rebuilds (wave 6)

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision: `81fb3c0d691b2b95f79d316c4ae4d0ee70447c13`. Static ELF reads
and offline rustc 1.95.0 builds only. The captured node was not executed.

## Bounded question and result

Can the matched central `link_staking_user` wrapper source, combined with the
established inlined alias lookup and recording `Exchange` shift, reproduce the
two remaining action 11 entry wrappers?

Not completely. Both independent builds have the exact complete-FDE extent of
2,206 bytes and bind all 17 compiler relocation fields to the observed target
destinations. Each retains the same 19 differing bytes in three inverted local
conditional-branch layouts. **Neither body is relocation-qualified or
registered. There is no new byte-window credit and no acceptance-gate change.**

| Copy | Complete FDE (ELF VA) | Raw-equal | Non-relocation equal | Relocations bound |
| --- | --- | ---: | ---: | ---: |
| timed | `0x54f56c0..0x54f5f5e` | 2,132/2,206 | 2,119/2,138 | 17 |
| recording | `0x552bfd0..0x552c86e` | 2,133/2,206 | 2,119/2,138 | 17 |

The residual offsets in each body are 267–271, 273–274, 765–766, 768,
1029–1033 and 1035–1038 inclusive. Local branch opcodes and displacements are
not relocation fields and are not masked. `records.json` preserves all offsets,
body hashes and relocation bindings; `rebuilt.hex` contains only unplaced Rust
compiler output.

## Source and target observations

- Sources are the pinned `account-wrappers/main.rs`,
  `validator-dispatch/{handlers.patch,boundary.rs}` and
  `link-staking-wrapper/link.patch`. The verifier applies the established
  `check1` match spelling, two-hop alias lookup, timed/recording state layouts,
  and the whole-function `return if` result shape. The request-side central
  `cold_path` hint is removed; the finalize-side hint remains.
- The exact extent requires rustc 1.95.0, 16 codegen units, ThinLTO and
  `--machine-sink-split-probability-threshold=100`. Without that option the
  timed build is 2,308 bytes; without the finalize hint it is 2,200 bytes.
- The finalize call uses GOT slot `0x64e7a80`, whose relative relocation reaches
  writer `0x469fe90`. The request continuations are `0x5611bd0` (timed) and
  `0x5611a20` (recording); both are direct callees of the handler listed in
  `RE-010-node115-action-entry-inventory/entries.tsv`.
- The residual branches comprise two tree-search loop-exit layouts and the
  `PriorKey` rejection layout. Their source-level spelling and the original
  compiler flags remain inferences, not recovered source provenance.

## Negative controls and limitations

The focused test requires a fresh build to reproduce every committed byte and
record. It rejects opcode changes, a changed residual branch, a moved
relocation field, substitution of the other copy, an interchanged request and
finalize binding, and a missing request binding. It also checks that neither
partial ID occurs in the registry.

Explicit returns inside each arm, `check1` spelling changes, branch-weight
options, tail-duplication profiles and alternate cold-path placements did not
remove the residual. These are bounded negative results, not proof that no
source form can match. Handler bodies and shared callees are stand-ins for this
wrapper comparison and receive no credit here. No linked-image, behavior,
complete-handler or component-identity claim is made.

Next: find the source or compiler block-placement condition that reverses the
three branch layouts without changing the exact extent, then rerun this
verifier before considering registration.

## Reproduce

```sh
cargo +1.95.0 fetch --locked --manifest-path \
  research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness/Cargo.toml
python3 research/work-items/RE-010-node115-timed-recording-wrappers-wave6/verify.py
python3 tools/run_tests.py --only test_action_dispatch_timed_recording_wrappers_wave6_115.py
(cd research/work-items/RE-010-node115-timed-recording-wrappers-wave6 && sha256sum -c MANIFEST.sha256)
```
