# RE-007 #3916 · Oracle cap ring promotion to BTreeMap

Risk caller evidence for foundation rust-alloc. Linux x86-64 #115
artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f6187b6386c03bfbf1a2266ed66f85923e9c619a. MIT static replay.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7 and rustc
1.95.0 (59807616e). Use independent empty build directories.

    q=research/work-items/RE-001-node115-alt-l1map-library
    d=research/work-items/RE-007-node115-risk-oracle-scaled-value/cap-promotion-collect
    for n in 1 2; do
        b="$PWD/work/i3916/lib$n"
        CARGO_NET_OFFLINE=true python3 -B "$q/rebuild.py" --build "$b"
        python3 -B "$d/compare.py" "$b" >"work/i3916/c$n"
        cmp "work/i3916/c$n" "$d/offline.txt"
    done
    python3 -B -m unittest tests.test_node115_alt_l1map_library
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Test results: Two locked Rust release ThinLTO builds of the RE-001
library, 268 original windows per build. Identical new comparison
logs. Six library tests passed. No node or probe execution.

Proof of change: The two insert FDEs from cap-insert-link call these
collectors at +478. The table gives ELF VA intervals from .eh_frame,
equal positions before and after placement, and the selected calls.

| Collector | Before | After | Vec collect | bulk_push | insertion sort |
|---|---:|---:|---|---|---|
| [0x23b0ae0,0x23b0c77) | 372 | 407 | 0x2370d80 | 0x1d1d7d0 | 0x26cffe0 |
| [0x5168930,0x5168ac7) | 373 | 407 | 0x5b85a00 | 0x4cdb990 | 0x53e9670 |

Runtime logs: [offline.txt](offline.txt) preserves input and output
hashes, full placed hex, exception bytes, raw call instructions, ELF
relocations, all trials and 20 failed single-bit variants covering the
entry and every call field.

## Implementation and comparison

Library function 5 uses a u64 key and Option<f64> layout stand-in.
Sibling FDEs 0x23a34c0 and 0x516bc70 supply candidate bindings for
each compiler symbol. Their sort slot alone fails at +353. Expand
that pool to RELATIVE slots pointing to complete 272-byte FDEs equal
to the peer outside eight decoded four-byte call operands. Both
collectors uniquely select slot 0x64e56f0 to 0x4f3a720, distinct
from the peers' 0x4f3ccc0. Placement tests symbol or slot minus
field VA minus four, requiring a single address across both frees.
Selection uses observed equality. No final masks. The original
comparator also checks LSDA bytes, slots and the unwind PLT.

## Results and limitations

Controller candidates to replace node115-alt-l1map-library-23b0ae0
and -5168930 at existing attribution. Gain 69 equal positions with
zero new coverage. No gate change. Private types, transitive helper
identity and whole ELF remain open. Next compare the two unequal
Vec collector implementations with shared allocator placements.
