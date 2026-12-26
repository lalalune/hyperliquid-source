# RE-009 · #3923 · Catch-up end-of-block selector

Component `abci`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `e558ef9e57044b574eaedf34351c5647cdc0fb97`.

**Partial result.** Can the existing selector and both history records compile
as one function with the call structure seen during catch-up? The compact
model reproduces the selected effects and the iterator checks. Its full
function is 117 bytes shorter than the node. This is an extent mismatch.
There is no shared relocation mask, aligned byte credit or gate change.

## Observations

Addresses are ELF virtual addresses. The call at 0x2d24ed9 reaches
0x2d25620. FDE 0x119bd3c covers [0x2d25620, 0x2d275c3). The
[catch-up transition](../RE-009-node115-abci-catchup-transition/README.md)
establishes the selector behavior. The [history retention packet](../RE-009-node115-abci-history-retention/README.md)
identifies the two maps and the split between inline and separate steps.
These counts are inputs to the model, not an independent discovery.

| Complete function | Bytes | Decoded instructions | Calls | Separate L1Map inserts |
| --- | ---: | ---: | ---: | ---: |
| Outlined map control | 5,150 | 1,148 | 146 | 2 |
| Inline map probe | 7,982 | 1,673 | 162 | 0 |
| Node #115 | 8,099 | 1,688 | 170 | 0 |

The comparison follows direct calls to the raw operation, both retention
paths, checkpoint save, linked digest and visor publication. Each path
takes 50 reverse steps. For the first five raw and four linked steps the
model selects the ring or calls the tree boundary. Each remaining step
calls a separate iterator helper. The target and compiler pass rsp in
rdi, test the returned rax and branch on zero to one common exit per
history. An absent item skips that history's split.

| Path | Target helper | First and last target call | Missing exit | Probe offsets | Calls |
| --- | --- | --- | --- | --- | ---: |
| Raw, engine +0x400 | 0x2666c80 | 0x2d25ec8 to 0x2d261b4 | 0x2d262ac | +0x8c4 to +0xba0 | 45 |
| Linked, engine +0x3e0 | 0x2666cd0 | 0x2d26bfd to 0x2d26efa | 0x2d2701c | +0x154e to +0x183b | 46 |

Each compiler helper matches 70 of 74 bytes before resolving its one
conditional branch. The verifier checks the intermediate jump thunk,
binds the branch to the previously identified tree iterator 0x239a3d0
and compares all 74 bytes independently at both addresses. These helpers
already have evidence. They are not registered again.

## Implementation and limits

[build.py](build.py) stages the [compact selector](../RE-009-node115-abci-end-root/probe/end_root.rs),
[history](../RE-009-node115-abci-end-block-history/probe/hist.rs) and
repository L1Map in scratch. It retains the layout assertions, including
the output payload size 0x80, state pointer at +0x450 and two map offsets.
It specializes the 50th-item search into explicit Rust steps and requests
inlining for record, insert, entry and the first reverse steps. A
non-inlined tree boundary keeps the tree iterator out of the selector.
The control leaves the map insert and entry at their original settings.
Two further controls select 49 items or swap the inline counts. Both
fail the expected call-order check.

[selector.bin](selector.bin) is the complete unplaced selector body.
[objects.json](objects.json) retains its relocation list and the helper
bodies and fields. Only numeric ThinLTO suffixes on anonymous constants
are removed from labels. No instruction bytes are changed. The
[comparison](records.json) uses target VAs and compiler section offsets.
[controls.json](controls.json) records the three alternate builds.

The selector has 91 six-byte conditional exits at the iterator calls.
The probe has 81 six-byte and ten two-byte exits. The 40-byte difference
in branch encoding does not explain the whole gap. The layout, remaining
calls, cleanup paths and unwind data are unresolved. The external callees
are boundaries. No runtime equivalence, complete call closure or
whole-selector identity is claimed.

## Reproduce

From the repository root on Linux x86-64 with Rust 1.95.0, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33, with a writable work directory:

```sh
p=research/work-items/RE-009-i3923-catchup-selector-115
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B tools/run_tests.py tests --only tests/test_abci_catchup_selector_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Direct rustc builds use edition 2024, optimization level 3, overflow
checks, 16 codegen units, ThinLTO, PIE and an import limit of 60.
No Cargo resolution or network access is needed. The rebuild compares
two clean compiler outputs, then checks all three controls. Neither
the captured ELF nor any compiler output is executed.

Next question: which cleanup boundaries explain the eight missing calls
and the different branch lengths at the ends of both iterator runs?
