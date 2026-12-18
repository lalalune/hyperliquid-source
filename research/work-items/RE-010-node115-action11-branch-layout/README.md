# RE-010 #3924: action 11 branch-layout residual

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision: `ba481743914ddaf3aec00bbb78c0a1d178cc4887`. This is a separate
follow-up to the partial wave-6 packet, not a modification of that branch.
All work used static ELF reads and offline rustc 1.95.0 builds; the captured
node was not executed.

## Bounded question and answer

What source or compiler condition causes the three inverted local-branch
layouts and 19 residual bytes in each timed/recording `link_staking_user`
wrapper?

The immediate compiler condition is identified, but the target-producing source
or build setting is not. In the exact-extent source build, all three sites are
**50/50 successor-probability ties in LLVM machine block placement**. The pass
keeps the tree-search/PriorKey continuation as the conditional branch and jumps
to the exit. The target instead contains a conditional branch to the exit and
a jump to the continuation; these are equally weighted alternatives in the
source build. The fourth tied `check1`
branch already has the target orientation. Thus this is a block-order/tie-
resolution residual, not a wrong condition, handler call, or relocation mask.

No tested source spelling or placement option reproduced the target choices
while preserving the complete extent. **Neither wrapper is relocation-qualified
or registered; there is no byte-window credit and no acceptance-gate change.**

| Copy | Complete FDE (ELF VA) | Extent | Non-relocation equal | Residual | Relocations bound |
| --- | --- | ---: | ---: | ---: | ---: |
| timed | `0x54f56c0..0x54f5f5e` | 2,206 B | 2,119/2,138 B | 19 B | 17 |
| recording | `0x552bfd0..0x552c86e` | 2,206 B | 2,119/2,138 B | 19 B | 17 |

The differing offsets remain 267–271, 273–274, 765–766, 768, 1029–1033 and
1035–1038. Local branch opcodes and displacements are compared, never masked.

## CFG evidence

The timed target sites are:

- `0x54f57cb: je 0x54f592c; jmp 0x54f57e8`, first tree-search exit;
- `0x54f59bd: je 0x54f59ff; jmp 0x54f59d4`, second tree-search exit;
- `0x54f5ac5: je 0x54f5c3f; jmp 0x54f5ad5`, `PriorKey` rejection;
- `0x54f5c13: je 0x54f5c3f; jmp 0x54f5c1a`, already-matching `check1` control.

A fresh `-print-after=block-placement` build shows successors
`0x40000000 / 0x40000000` (50.00% each) at machine blocks `bb.6`, `bb.23`,
`bb.34`, and `bb.49`. The first three are the residual sites; `bb.49` is the
already-matching fourth branch. `cfg-evidence.json` preserves the exact block
successors and branch instructions. The source instead emits `jne` to the loop
or rejection continuation followed by `jmp` to the exit at the first three.

Fully matched wrappers prove that either orientation can be correct for this
same admission macro. Actions 5, 64 and 72 use `je` at the analogous sites;
actions 1, 17, 47 and 61 use `jne`. Action 0 is not a matched control: its
current 1,809-byte build retains 15 differing bytes under both standard and
machine-sink profiles. Therefore there is no universal target orientation and
no justification for rewriting bytes.

## Negative results

`controls.log` preserves the focused experimental outcomes. In particular:

- Ext-TSP, disabling placement, exit-block biases 0–200, placement-tail-dup
  controls and predecessor limits did not produce a match.
- Marking request/finalize callees cold changed the extent; it did not provide
  a valid profile.
- Splitting the two prior-key tests left all three orientations inverted and
  shortened the function to 2,188 bytes.
- An explicitly unstable `std::hint::unlikely` probe, enabled only with
  `RUSTC_BOOTSTRAP=1`, still produced 2,206 bytes and the same 19 differences.
  It is a diagnostic, not a provenance or compiler-flag claim.
- Previously established direct-return, match-spelling, branch-weight, cold-
  path and tail-duplication variants also failed; the original negative
  observations remain in the wave-6 packet.

The evidence does not establish what historical source or build configuration
broke these ties in the target. Profile-guided layout, a different surrounding
source shape, and an unidentified build setting remain hypotheses, not findings.

## Reproduce

```sh
cargo +1.95.0 fetch --locked --manifest-path \
  research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness/Cargo.toml
python3 research/work-items/RE-010-node115-action11-branch-layout/verify.py
python3 tools/run_tests.py --only test_action_dispatch_action11_branch_layout_115.py
(cd research/work-items/RE-010-node115-action11-branch-layout && sha256sum -c MANIFEST.sha256)
```

The verifier freshly rebuilds both bodies, checks every non-relocation byte and
all 17 relocation targets per copy, and checks the no-machine-sink/no-finalize-
hint extent controls. The focused test also rejects opcode, residual, relocation
and copy substitutions and checks that neither partial ID is registered.
Handler bodies and shared callees remain stand-ins; no linked-image, behavior,
complete-handler or component-identity claim is made.

## Validation scope

The four focused tests and `make verify` pass in this worktree; packet validation
covers 11,129 manifests and 82,511 entries. `make catalogue-check` reports stale
`research/catalogue/components.json`. Regenerating it also introduces unrelated
risk implementation paths and unrelated prior comparison rows already present
in the base inputs. Those generated shared-file changes were reverted. This
packet does not claim to repair that baseline catalogue drift.
