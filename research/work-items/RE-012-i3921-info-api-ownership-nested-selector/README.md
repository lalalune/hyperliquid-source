# RE-012 / #3921: nested vote-response selector and borrowed-row handoff

Component: info-api. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference/source baseline: `b2ebe0cd1`; worker 41, `codex/next-nine-41`.
Independently authored MIT Rust and static observations. No gate request.

## Question and distinct scope

Recover unresolved selector `0x26994a0`, reached twice by response collector
`0x2360db0`. Prior worker-41 commit `7da2f3c697b9f8906c19106aca298eff6f262472`
reconstructed iterator `0x238c6d0` and explicitly left this selector open.
That commit was inspected on the prior local branch, not assumed merged.
Fresh main, available prior branches, packet README searches and byte-window
records contained no implementation of `0x26994a0` or collector `0x22bdb00`.
Current `src/info-api` has snapshot-backed vote response formatting; it does
not supply this native nested selector. The catalogue assigns read-only info
requests to info-api; its seed file contains no inferred address seeds.
No literal/inventory interpretation supplies the findings below.

This packet reconstructs the **whole selector function with an explicit external
collector dependency**, not that collector's implementation. Tests substitute
a capture stub for the callee; no test result represents collector equivalence.
The contribution resolves the nested representation, selection rule, borrowed
iterator handoff, and absent-versus-empty response distinction.

## Original binary observations

ELF virtual addresses mapped through PT_LOAD, without rebasing. FDE
`0x26994a0..0x269974b` is 683 bytes / 180 instructions, has no LSDA, and contains
two returns and exactly one call. Complete instructions and original bytes are
in `raw.txt`; FDE/CIE, direct branches, caller/callee extents and original call
bytes are in `observations.json`. Decoding consumes the full extent, with every
branch landing on an instruction boundary. No broad decompilation was used.

Caller FDE `0x2360db0..0x23614a0` calls at `0x2360ef3` and `0x2361223`.
RDI is the output pointer; RSI points to the input row. Selection starts at
row+24. A word equal to `0x8000000000000000` selects tree representation;
the first test implements this by NEG followed by JNO. Other values select
the ring representation. These are structural names, not recovered Rust types.

| Level | Ring stride | Tree u16 length | Child-zero pointer | Selected value |
| --- | ---: | ---: | ---: | ---: |
| Outer, at row+24 | 40 | node+0x1c2 | node+0x1c8 | node+8 |
| Middle | 64 | node+0x2ca | node+0x2d0 | node |
| Inner, to iterator | 20 | not inspected here | not inspected here | borrowed rows |

Tree descriptors contain tag/root/height. Null root means no selected value.
A nonempty node immediately supplies its first value, even at nonzero height.
An empty node follows child zero while height remains; an empty leaf yields
no selected value. It does **not** always descend to the leftmost leaf.

Ring descriptors contain capacity/base/head/count. Under the ordinary valid
ring domain `head < capacity`, `count <= capacity`, selection takes physical
index zero if the logical sequence wraps, otherwise its final logical element.
Equivalently logical index `min(capacity-head, count-1)` is selected when count
is nonzero. Both target loops compute count-1 by maintaining accumulator plus
remaining equal to count, halving remaining until it is one. This is not a
midpoint selection. Count zero at either outer or middle level writes only
output word zero and skips the collector, preserving the inactive payload.

The innermost collection is converted to a nine-word **borrowed** iterator:

- Tree: `[root!=0, 0, root, height, root!=0, 0, root, height, count]`.
  Null root forces count zero without loading the descriptor count field.
- Ring: `[2, first_start, first_end, base, second_end, 0, first_end, base,
  second_count]`, with pointers stepping in units of 20 bytes. Wrapped rings
  split at capacity; empty rings use base for all four range endpoints.

Even an empty innermost collection calls `0x22bdb00` with output+8 and the
stack iterator. After it returns, the selector writes output tag 1 and returns
the original output pointer. Thus **absent outer/middle** and **present but
empty inner** are distinct. Selector stores target only its stack/output;
no input collection or node is changed by the selector's own instructions.
This does not establish transitive request purity or snapshot locking.

Collector FDE `0x22bdb00..0x22bdf99` is a separate 1,177-byte dependency. Compact
witnesses bind its 20-byte pointer step, 16+4-byte row loads, count*20 sizing,
copy to returned storage, and later 0xe8-byte storage request. The storage call
at `0x22bdc6e` uses slot `0x64df480`; its actual R_X86_64_RELATIVE relocation
has addend `0x6355830`. Allocation is inferred from this sizing/storage pattern;
this packet does not claim allocator implementation closure. Sorting,
deduplication, tree construction, cleanup and unwinding inside the collector
remain unimplemented here. In particular the eventual response is not proven
to retain the borrowed pointers: the witnessed collector path copies rows.

## Independent implementation and comparison

`model.rs` reconstructs the selector ABI and complete normal transition.
`collect_rows` is deliberately unresolved in the library object and captured
by a test-only stub that writes distinctive payload words. No source was
copied from inferred/unlicensed code. Dependencies are only Rust core/std;
there is no invented Cargo graph. Valid live backing storage, correct tree
links/height, valid ring bounds, and nonoverflowing pointer arithmetic are
explicit preconditions. Malformed pointers are never executed. Extra Rust
arithmetic/division checks are not target panic equivalence.

Three tests cover 91,520 valid ring pivot combinations (capacities 1..64),
11,968 split-range combinations (capacities 1..32), and 64 mixed representation
fixtures: all eight tree/ring combinations, inner empty/nonempty, and zero to
three empty ancestor nodes. They also check missing outer/middle values,
empty leaves, nonempty internal roots, preserved inactive output payload,
return pointer, and caller-owned input snapshots. A logical modular-index
oracle independently validates pivot and concatenated iterator ranges.
Fixtures are synthetic structural controls, not captured runtime state.

Replay checks 61 semantic instruction anchors, full-body identity, both caller
edges, sole outgoing call and actual storage relocation. Eleven operand-byte
mutants must fail semantic checks before body hash comparison. Four compiled
Rust mutants (wrong nonwrapped index, suppressed wrap, wrong second-range
length, wrong success tag) must fail assertions with exit 101. Crashes and
timeouts do not count as passing negative controls.

Two optimized Rust 1.95.0 builds in distinct source directories, remapped to
`/evidence`, produce identical objects. Complete source symbol: **625 bytes**;
complete target FDE: **683 bytes**. `comparison.json` retains full hashes and
all source relocations, including `collect_rows`; `source-disassembly.txt`
retains the source body. **Extent mismatch**, no normalization masks, no
truncation, no byte transplantation, no identity or coverage credit.

## Reproduce and validation

From the repository root, with no arguments:

```sh
python3 -B research/work-items/RE-012-i3921-info-api-ownership-nested-selector/replay.py
```

The script discovers the repository from its own location, uses temporary
build directories under ignored `work/worker41-selector`, and never rewrites
tracked evidence by default. `--record` is explicit authoring mode. Python
3.12.3, Capstone 5.0.7, pyelftools 0.33, repository `tools/fde_extents.py`, GNU
objdump 2.42, rustc 1.95.0 (59807616e). Build flags: `--edition=2024
--crate-name nested_selector --crate-type=lib -C opt-level=3 --emit=obj
--remap-path-prefix <source-dir>=/evidence`. Tests use `--test` and one test
thread because the collector stub captures a single call. All builds are
sequential, below the two-job limit. Only independent Rust is executed.

`offline.log` retains the passing default replay. `make -j2 doctor verify`
passed (exit 0), including 39 imports, 10,456 packet manifests and 75,542
entries; verbose output is `work/worker41-selector-doctor-verify.log`.
`git diff --check` passed. Full suite/catalogue runs and registry integration belong to the
coordinator. No inventories/literals changed or interpreted, so `make
reproduce` is not applicable. No existing source, packet, generated file or
shared registry is edited.

Pre-commit fetch succeeded at `378e41ce5`. Searches of that tip for both
selector/collector addresses in packet READMEs, source, tests and byte windows
found no overlap. New info-api source changes concern subaccounts, not this
selector. The branch was not merged or rebased. Default replay also passed
when invoked from `work/`, confirming independence from the current directory.

## Remaining gaps

Collector `0x22bdb00`, its allocator/sort/tree helpers and exception metadata;
source/target compiler and data identity; enclosing request ownership and
locking; response serialization and source integration. Next useful bounded
question: recover the collector's row comparator and duplicate handling before
reconstructing its allocation and tree-construction paths. No full-scope gate
is advanced by this selector proof.
