# RE-001: bind a #115 ABCI caller to the L1Map cleanup tails

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses. The only input is the retained authenticated ELF; no captured instructions are executed.

## Question and previous evidence

[The prior tail packet](../RE-001-node115-upper-l1map-drop-variants/tail-bindings/README.md) bound two distinct 32-byte and 40-byte L1Map drop candidates, at `0x2303d10` and `0x2301f80`, to their child tails. It did not trace their enclosing caller. The [ABCI execution packet](../RE-009-node115-abci-checkpoint-execution/ranges.tsv) labels the FDE containing `0x2d242fd` as `engine_apply_block_live` and records its direct edge to `0x22ed900`. This packet joins those independently recorded edges and validates the selected cleanup branches.

## Observed instructions

- The earlier ABCI-attributed FDE `0x2d23610..0x2d2561c` sets up a stack destination at `rsp+0x1a0`, loads `rsi` from `rsp+0x1f0`, derives `edx` from `[r13] == 2`, and calls `0x22ed900` at `0x2d242fd`.
- In `0x22ed900..0x22ee14d`, the selected tail calls the 40-byte-stride candidate at `0x22ee0e9` with `rsp+0x10`; the candidate is called again at `0x22ee13a` with `rsp+0x130` under a separate condition.
- Between those calls, the low-byte register `bpl` and the comparison of `rsp+0x150` against the qword at `rsp+0x128` gate the call at `0x22ee118` to the 32-byte-stride candidate. The verifier checks both bypass destinations, not just a list of nearby call bytes.

The bounded conclusion is a direct call chain from the previously ABCI-attributed extent to an extent containing these cleanup paths. It does not establish source-level K/V types, runtime reachability of a particular branch, or that a checkpoint's specific state root uses these maps. Unwind ranges are anchors, not proof of source-function boundaries. Other indirect and nonselected callers remain out of scope.

## Reproduce and controls

From the repository root with Python 3.11 and Capstone 5.0.6 (macOS arm64 was used for this run):

```sh
make fde-index
work/analysis-venv/bin/python -B research/work-items/RE-001-node115-abci-l1map-cleanup-callers/verify.py
```

The verifier checks the #115 digest and pinned FDE index, complete instruction decoding from the two selected extent starts, 26 instruction bytes/mnemonics, and nine direct branch destinations. Every selected displacement is individually changed in a negative control and must stop resolving to its expected target. [Actual offline output](offline.log) records the decoded witnesses and test result. This is partial caller/branch evidence; it does not register compared-byte credit or mark a component gate complete.
