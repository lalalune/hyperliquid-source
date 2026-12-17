# RE-008: trace a ring-backed optional input into the #115 staking call

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. All addresses are link-time ELF VAs; the ELF is read as data and is not executed.

## Question and prior evidence

The [staking epoch selection packet](../RE-008-node115-staking-crate-map/epoch-reward-selection/README.md) identifies `0x3c3f780` and the staging call at `0x3c3f938`. The [L1Map tail packet](../RE-001-node115-upper-l1map-drop-variants/tail-bindings/README.md) establishes selected drop wrappers. The existing [ring search census](../RE-006-open-interest-gate-115/call_sites.tsv) lists `0x22ed9ea` as a call to `0x45547e0`, but does not connect its result to this staking input. The independent [staking output packet](https://github.com/lalalune/hyperliquid-source/pull/11309) traces the output side and is not a prerequisite for these checks.

## Observed ring path

The FDE `0x22ed900..0x22ee14d` loads an owner pointer from `[rsi]`. If owner `+0x80` is 1 it copies owner `+0x88` to a local comparison word and reads owner `+0x590`. The word equal to `0x8000000000000000` branches to a separate tree-shaped path, which this packet does not reconstruct. On the other branch the code passes owner `+0x590` and the local comparison word to `0x45547e0` at `0x22ed9ea`.

After the helper, low-bit-set `al` or `rdx >= [owner+0x5a8]` bypasses to the staking call with `r8d=0`. On the selected successful arm, the code adds owner `+0x5a0` to `rdx`, conditionally subtracts the `+0x590` word once, multiplies the resulting index by 16, reads a qword at `[owner+0x598] + index*16 + 8` into `r9`, and sets `r8d=1`. The call through slot `0x64e4f40` resolves statically via `R_X86_64_RELATIVE` to `0x3c3f780`. The callee spills `r8` and `r9` to adjacent stack slots and forwards a pointer to those slots inside the arguments passed at `0x3c3f938` to `0x422c320`.

The bounded result is the conditional provenance of these two argument words on the selected ring-backed path. It does not infer the logical type, ownership, or root contribution of the payload; the bypass does not prove any particular `r9` value. The tree representation, runtime symbol binding, helper body behavior and other calls are outside this packet. FDE extents are unwind ranges, not proved source-function boundaries.

## Reproduce and controls

Tested on macOS arm64 with Python 3.11 and Capstone 5.0.6:

```sh
make fde-index
work/analysis-venv/bin/python -B research/work-items/RE-008-node115-staking-ring-input-provenance/verify.py
```

The verifier checks the pinned ELF and FDE index, four selected unwind extents, complete caller/callee decoding, 42 instruction anchors, eight direct control-flow targets, independent mutated-displacement controls, and the indirect call's ELF relocation. [Raw offline output](offline.log) contains the actual decoded witnesses. This is static partial evidence and adds no compiled-byte coverage or acceptance gate.
