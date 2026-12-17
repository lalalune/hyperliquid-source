# RE-012: node #115 `run-non-validator` checkpoint loader handoff

- **Component:** `node-runtime` / startup-to-ABCI handoff
- **Bounded question:** Does the documented CLI mode `run-non-validator` reach the checkpoint startup loader and pass its selected startup result to the shared engine builder?
- **Target:** Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Coordinate system:** linked ELF virtual addresses before load bias. No captured binary execution or emulation.
- **Source base:** `576fbd049a77bc4a6f3f6fb467c75845af4c42d8`; target artifact identity is separately pinned by the verifier.

## New connection

The existing evidence separately maps the CLI command tags and executor targets, the parent async startup poller, its checkpoint/join stage, the loader, and the engine builder. This packet adds the missing instruction-level join between those packets for one selected normal route.

1. The existing command contract assigns tag `2` to `run-non-validator`. The executor's dispatch table at `0x60411c` maps tag 2 to `0x2ae45b7` (index 0). This association reuses the existing command contract; the verifier independently checks the target table entry.
2. That selected branch calls `0x2aeaef0` at `0x2ae4627`. In that poller's selected path, `0x2aec151` calls `0x2af0660`.
3. The startup poller calls `0x2b41b70` at `0x2af0a5f`. Its selected non-validator startup route reaches the checkpoint/ABCI loader through relocated slot `0x64e7728 -> 0x3c12800` at `0x2b41f2d`. The existing RE-008/RE-017 packets describe the selected height check, replica-command state lookup, loader behavior, and failure branches; this packet does not re-claim those internals.
4. On the selected normal completion route, `0x2af0660` returns an output object to its caller. The caller copies the first `0x380` bytes to a local buffer, reads the qword at output offset `0x380` (`rsp+0x760`) into `rbp`, then passes `rbp` to the engine builder through relocated slot `0x64e7440 -> 0x5a6bfb0`.

This closes the static handoff from the named CLI mode through checkpoint startup/loading to the shared engine builder. It is not evidence of live filesystem contents, successful node startup, or complete storage/service initialization. The `0x380` field's higher-level type is not inferred here. “Selected normal route” excludes pending and failure returns.

## Observations, inferences, and limits

Observed instruction bytes and relative table/relocation targets are checked by `verify.py`. Function labels and roles are reused only from the cited work items. The association of tag 2 with the CLI spelling, and the interpretation of the loader and builder addresses, depend on those existing packets. Register/stack value flow assumes ordinary ABI behavior and no intervening alias writes along the pinned selected paths. This packet does not claim all branches of these large async state machines, a complete command-to-service mapping, an actual initialized storage instance, or an acceptance-gate change.

Related evidence: [CLI tag-to-dispatch join](../RE-012-node115-cli-command-dispatch-origin/README.md), [CLI target table](../RE-012-node115-cli-command-target-table/README.md), [startup box and loader boundary](../RE-008-startup-initial-box-115/README.md), [startup loader handoff](../RE-017-abci-loader-handoff-115/README.md), [join task await](../RE-008-join-initial-state-await-115/README.md).

## Reproduction

From repository root:

```sh
python3 research/work-items/RE-012-node115-nonvalidator-checkpoint-storage-chain/verify.py
```

The verifier authenticates the full artifact digest, maps VAs through ELF load segments, checks eight instruction windows, resolves the tag-2 relative-table entry, and parses `.rela.dyn` to verify both relocated call targets. It performs nine one-byte corruption controls. `windows.txt` preserves the selected disassembly and relocation rows. The verifier reads but never executes the target. Static inspection used GNU objdump 2.47; no objdump output is an input to the verifier.

No component progress gate is requested. The next bounded gap is to prove the complete selected result-object transfer through all intervening aliases and identify the builder's storage effects and cleanup/failure ordering, with independent review before broadening.

## Correction (later review)

Step 3 does not hold for tag 2. `0x2ae45b7` stores mode byte 2, which reaches input byte `+0` of `0x2af0660`. At `0x2af06d9`, mode 2 selects the `0x2af45f0` arm. The [mode-2 route packet](../RE-012-node115-nonvalidator-mode2-startup-route/README.md) shows by reachability that this arm and its state-4 resume never reach the `0x2b41b70` call at `0x2af0a5f`, and therefore never reach the `0x3c12800` call at `0x2b41f2d`. The eight pinned instruction windows and both relocations remain correct. The step 4 handoff of output `+0x380` to `0x5a6bfb0` holds for the mode-2 result. On this route, that word comes from `0x2af45f0` and not from the loader.
