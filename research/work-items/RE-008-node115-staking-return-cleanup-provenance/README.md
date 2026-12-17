# RE-008: bind the #115 staking call output copies to a cleanup operand

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Coordinates are link-time ELF virtual addresses. The captured ELF is read as data and is not executed.

## Question and prior evidence

The existing [staking epoch selection packet](../RE-008-node115-staking-crate-map/epoch-reward-selection/README.md) associates `0x3c3f780` with staking reward staging and records two callers from begin-block paths. [Earlier L1Map tail analysis](../RE-001-node115-upper-l1map-drop-variants/tail-bindings/README.md) establishes the selected 32-byte-stride drop wrapper at `0x2303d10`. The bounded question is whether another statically resolved call into that staking extent feeds a local value later passed to this wrapper.

## Observations

- In unwind extent `0x22ed900..0x22ee14d`, the call at `0x22eda47` uses RIP slot `0x64e4f40`; its `R_X86_64_RELATIVE` addend is `0x3c3f780`. Immediately before the call, the code passes `rsp+0xb0` in `rdi`, `r14+0xd88` in `rsi`, a byte loaded from `r14+0xb9a` in `edx`, and `r14` in `rcx`.
- On the selected callee return path, `0x3c3f799` saves the incoming `rdi`; `0x3c4030f` reloads that pointer and `0x3c40317..0x3c40332` writes four 16-byte chunks to offsets 0, 0x10, 0x20 and 0x30 before returning. Other exits are not covered by these witnesses.
- Immediately after the call, four 16-byte loads from `rsp+0xb0..+0xf0` are copied to `rsp+0x130..+0x170`. The qword copied to `rsp+0x150` is the qword subsequently compared against `rsp+0x128` and, on the non-bypass branch, the address `rsp+0x150` is passed to `0x2303d10` at `0x22ee118`.
- The qword at `rsp+0x128` was formed as the value `0x8000000000000001` through `rbp+1`; the earlier branch also compares the qword at `rsp+0x130` to that value. This assumes the intervening indirect callee preserves `rbp` under the x86-64 ABI; runtime callees and external bindings were not observed.

This establishes a static producer-call/local-copy/cleanup-operand relationship, conditional on the decoded control flow. The observed callee stores establish that all 64 bytes are written on that selected return path; the witnesses do not establish all possible exits. It does not establish the K/V types, the semantics of the sentinel, runtime branch reachability, or that the map participates in a particular root. Existing staking labels remain prior inferences. FDEs are unwind extents, not independently proved source-function boundaries.

## Reproduce and controls

From the repository root (tested on macOS arm64 with Python 3.11 and Capstone 5.0.6):

```sh
make fde-index
work/analysis-venv/bin/python -B research/work-items/RE-008-node115-staking-return-cleanup-provenance/verify.py
```

The verifier checks the ELF and FDE index digests, three selected FDE extents, 43 decoded instruction anchors, the indirect slot and relocation, and three direct branch/call targets. Separate corruption controls change each direct displacement, the indirect slot displacement, and the relocation addend. [Raw offline output](offline.log) records the actual decoded instructions and results. This is partial static evidence; it adds no compiled-byte comparison or full-scope acceptance gate.
