# RE-007: node #115 notional large-count sort comparison paths

- Component ID: `risk` (`RE-007`)
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: `2da45cb0a761cff6b478e40421699857d87a94df` / none
- Claim status: the instruction-level observations below are byte-backed; algorithm labels are limited to their visible branches and calls
- Scope: the large-count helper path reached from the node #115 notional consumer, the resolved indirect sort-helper slot, selected run-detection and row-merge comparisons, and the immediately called helper boundaries. It does not reproduce the whole sorting routine.

This is a focused follow-up to the open boundary recorded in [the consumer packet](https://github.com/lalalune/hyperliquid-source/pull/7928): what the 21-or-more-row path's selected comparison sites inspect and how equal adjacent keys affect run detection. It does not repeat the earlier collector-to-consumer trace.

## Reproduce

From the repository root, with Python 3, Capstone 5.0.7, and GNU binutils:

```sh
python3 research/work-items/RE-007-node115-notional-large-sort/verify.py --target artifacts/node/115/hl-node
objdump -d --start-address=0x36f3280 --stop-address=0x36f3394 artifacts/node/115/hl-node
objdump -d --start-address=0x3e7c1d0 --stop-address=0x3e7c81e artifacts/node/115/hl-node
objdump -d --start-address=0x426f5a0 --stop-address=0x426faa9 artifacts/node/115/hl-node
readelf --debug-dump=frames artifacts/node/115/hl-node
readelf -rW artifacts/node/115/hl-node
```

The verifier authenticates the full artifact digest and five `.eh_frame` ranges, checks exact instruction bytes and call targets, resolves `R_X86_64_RELATIVE` slot `0x64ea1d0`, and runs byte/relocation corruption controls. It only reads and decodes the ELF; it never executes or emulates the captured binary.

## Evidence

The caller helper FDE is `0x36f3280..0x36f3394`. At `0x36f3327` it directly calls `0x3e7c1d0`, whose FDE is `0x3e7c1d0..0x3e7c81e`. The helper uses 32-byte row positions, and the selected sort code loads the first qword at adjacent row addresses (`0x3e7c390..0x3e7c39a`). The nearest dynamic-symbol annotations are not used as source-level function names.

| Selected path | Byte-backed observation | Limit |
|---|---|---|
| Initial run direction | `cmp r14,r11` at `0x3e7c397`, followed by `jb` at `0x3e7c39d`, branches when the second loaded first-qword value is below the first. | This establishes the branch predicate for the inspected adjacent pair, not a source-level key type. |
| Ascending-run extension | At `0x3e7c3d0..0x3e7c3e5`, the current first qword is compared with the previous one; `jb` at `0x3e7c3d9` ends this run when the current value is lower. Equality continues through the loop. | The run detector's local condition is not a proof of the full sorter relation. |
| Descending-run extension | At `0x3e7c410..0x3e7c425`, the same unsigned comparison is followed by `jae` at `0x3e7c419`; equality or an increase ends the descending run. | Equal adjacent keys are excluded from the reversed descending run. This only establishes the local run boundary. |
| Row reversal | The loop at `0x3e7c480..0x3e7c4a7` swaps both 16-byte halves of 32-byte rows, advancing one pointer by 32 and retreating the other by 32. | It does not establish that all output paths preserve global stability. |
| Merge selections | At `0x3e7c703..0x3e7c713` and `0x3e7c76b..0x3e7c778`, the selected code compares first qwords and materializes unsigned less-than / greater-or-equal conditions before choosing a 32-byte row pointer. | The packet does not identify all range roles or claim complete tie ordering across every merge branch. |

The call at `0x3e7c343` and three additional sites (`0x3e7c610`, `0x3e7c678`, `0x3e7c806`) use the slot at `0x64ea1d0`. Its `R_X86_64_RELATIVE` relocation resolves to `0x426f5a0`, a separate authenticated FDE (`0x426f5a0..0x426faa9`). That helper directly calls `0x4358680` and `0x439b250`, and calls back to `0x3e7c1d0` at `0x426fa38`. Thus the resolved slot target is a multi-branch helper in the sort call graph; no symbol name or source-level comparator role is assigned to it. The two nested helper FDEs are also pinned in `records.json`, with byte witnesses for selected first-qword comparisons.

## Results and limitations

The evidence establishes that selected large-path run-detection and merge sites compare qword zero of 32-byte rows using unsigned machine predicates. The run detector extends equality in an ascending run and stops a descending run on equality, so that particular descending reversal does not reverse an equal-key pair. This is not a claim that the full large-path result is globally stable or identical to the 2–20-row insertion path.

Still unknown: complete comparison behavior across every helper branch, the exact input range roles at all merge sites, full duplicate-key treatment after all partitions/merges, source-level types and function names, output ownership, and the downstream account-state effect. No captured binary execution, emulation, or runtime equivalence test was performed.
