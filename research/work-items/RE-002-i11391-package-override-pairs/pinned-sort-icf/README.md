# RE-002 #11391 · Folding the RocksDB pinned-pointer sort

Foundation / native-libraries, Linux x86-64 node #115 only
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base cd02edb0c5c12fec352006e3871865e18e697813. The sibling
pinned-pair-sort inputs are unchanged at c3ac493c51c50353588fb46d40833f6b4db7582b.

## Reproduce

From the repository root on Ubuntu x86-64 with GCC 13 libstdc++ headers,
binutils gold and the rustc 1.95.0 bundled LLD, run

    p=research/work-items/RE-002-i11391-package-override-pairs/pinned-sort-icf
    make fde-index
    python3 "$p/replay.py" > work/sort-icf.log
    cmp work/sort-icf.log "$p/offline.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Two offline runs produced identical output. The log records tool versions,
probe, object, linked ELF and body hashes, raw linked samples, target FDEs
and call encodings. No binary execution. The sibling MIT probe instantiates
the installed standard library under its existing terms. Only the public
wrapper name changes across nine GCC -O3 -std=c++17 -fPIC -ffunction-sections
builds. Link each set as a shared object without a layout script.

## Evidence

The prior isolated comparison fixed all 27 placements. This experiment lets
the linker place and fold the helpers. Each target group has three distinct
FDE starts for adjust_heap, insertion_sort and introsort_loop, with lengths
413, 213 and 680 bytes. ELF VA minus 4096 gives the target file offset.
All nine loops call themselves at +489 and their own heap at +573 and +639.
For example, the loop at 0x5d4a3f0 calls 0x5d49530 twice. Every linked
loop passes the same destination test. Flipping the first displacement bit
of the first heap call breaks it. Truncated and corrupted loops match none
of the nine target loops.

## Implementation and comparison

| Linker | ICF | Distinct heap / insertion / loop | Raw matches in address order |
|---|---|---|---|
| LLD 22.1.2 | none, safe | 9 / 9 / 9 | 9 / 9 / 3 |
| LLD 22.1.2 | all | 1 / 1 / 1 | 1 / 1 / 0 |
| gold 1.16 | none | 9 / 9 / 9 | 9 / 9 / 3 |
| gold 1.16 | safe, all | 1 / 1 / 1 | 1 / 1 / 0 |

All surviving triples within each build are byte-identical. Pair distinct
linked entries in ascending order with the corresponding target prefix.
The folded case compares only the first triple. Across all six builds the
linked loop equals the targets at 0x5dcbe60, 0x5e27e80 and 0x5e6ea90.
The other six differ only inside the two heap rel32 operands. No masks.
Unfolded links reproduce 7,674 of 11,754 bytes in whole equal bodies.

## Results and limitations

Under these inputs gold safe and both all modes collapse copies required
by the target. LLD safe remains indistinguishable from either none mode.
The probe does not identify the production linker, address significance
of other objects, Rust CGUs, wrapper placement, unwind payloads or the
integrated build. No new registry windows or full gate. Next resolve the
external caller groups and test their pair comparison and release edges.
