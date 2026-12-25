# RE-001 #3906 · Which vote state does the sorted iterator own?

Foundation allocation, rust-core dependency (core::ptr::drop_in_place glue; retagged from rust-alloc in RE-002-node115-core-owner-corrections-10). Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 176dfdc5d1. Static analysis only. One newly compared function.

## Observations

Addresses are ELF virtual addresses. The complete .text FDE
[0x1c5cfb0,0x1c5d003) has one direct incoming edge found by checking
E8/E9 candidates against caller instructions. At 0x1d140ec the
loader [0x1d13820,0x1d14101) calls it during unwind. That loader
advances the input by 272 at 0x1d1396d and uses the same stride in
the leaf at 0x1d13bdf. The copy at 0x1d139c5 moves the 264 bytes
following the initial word. Tags 135 and 136 control the input
and peeked row paths at 0x1d13987 and 0x1d13959.

The cleanup passes +272 to 0x282b3d0 at 0x1c5cfbe. It tests the
initial dword against 134 on return and again on exception. Values
through 134 reach 0x1c56b50 through the tail jump at 0x1c5cfdd or
the call at 0x1c5cff0. Unwind resumes through 0x63f0a50. A second
throw reaches the GOT slot at 0x64df4c0, resolving to 0x1680cab.

## Inference and comparison

[main.rs](main.rs) instantiates DedupSortedIter through collection
into a unit-keyed BTreeMap. The 272-byte record contains an optional
[global action](../RE-001-node115-alt-vote-ordering/) and an L1Map.
The inner value models two maps whose deque strides are 32 and 20.
The layout draws on the [wide vote builder](../RE-001-node115-wide-vote-builders-2d9a9f0/)
and [304-byte row drops](../RE-001-i3906-row304/). Exact field types
remain inferred. Walking the inner tree and retaining split_off affect
inlining. No runtime use of these operations is implied.

Two clean builds agree. The root has 64/83 raw bytes equal and 63/63
outside five four-byte PLT32 or GOTPCREL fields with addend -4.
One relocation-qualified root, zero raw-identical or unmatched roots.
CFI and 28 LSDA bytes agree. The comparison checks all destinations
and rejects 664 single-bit changes including redirects, both one-byte
shifts and both length changes. Widening the record to 280 bytes
preserves the full function length and changes only fixed byte +10
from 0x10 to 0x18 in the iterator offset. Masked peers 0x34abea0
and 0x4c325d0 have different targets and receive no credit.

The directly referenced iterator drop matches 0x282b3d0 (170/194
raw). Its element drop matches 0x277c620 (244/276), and the deque
drop at 0x24fd190 matches (347/406). The same compiled element drop
also matches the pending state at 0x1c56b50 (246/276). Their action
and cleanup destinations differ. All four comparisons agree on fixed
bytes, CFI and LSDA. The pending state symbol actually referenced
by the compiled root is 1009 bytes versus 276. The 276-byte alternate
does not resolve that binding. The loader gives 2231 versus 2273.
At the next level the action drop gives 785 versus 793 and the tree
drop 166 versus 1976. No helper or caller registration. No direct
vtable operand seen. Indirect callers, linked unwind addresses and
recursive identity remain open. No gate change. Next isolate the two
map drops in the loop at 0x1d13b54 and 0x1d13b60.

## Reproduce

Linux x86-64 CPUs 0–3, rustc 1.95.0, Python 3.12 with assertions,
Capstone 5 and pyelftools. [build.sh](build.sh) uses the sysroot and
repository MIT sources with overflow checks, opt-level 3, two
codegen units and ThinLTO import limit 100. No captured or probe
code runs. See [offline.log](offline.log) for the controls and
[census.json](census.json) for object hashes, FDEs, bytes and edges.

    p=research/work-items/RE-001-foundation-global-vote-iterator
    d=$(mktemp -d work/global-vote-iterator.XXXXXX)
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" >"$d/replay.log"
    cmp "$p/offline.log" "$d/replay.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x1c5cfb0 --stop-address=0x1c5d003 artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x1d13820 --stop-address=0x1d14101 artifacts/node/115/hl-node
