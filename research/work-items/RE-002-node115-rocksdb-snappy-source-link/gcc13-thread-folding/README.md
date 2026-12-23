# RE-002 #11391 · Does safe identical code folding preserve thread dispatch?

Foundation, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3c6a11d2fdff0ab3c5d8e9d5315c336efbdf7e5c. Static only.

## Reproduce

From the repository root with the FDE index and Python 3.12.3 run

    e=research/work-items/RE-002-node115-rocksdb-snappy-source-link/gcc13-thread-folding
    python3 "$e/replay.py" > work/folding.log
    cmp work/folding.log "$e/results.txt"
    (cd "$e" && sha256sum -c MANIFEST.sha256)

Two fresh runs reproduced all object and shared library digests. Replay
uses the sibling gcc13-thread-dispatch MIT probe, placements and comparison
helpers. The first source digest comes from the options-cleanup helper.
The probe line identifies the actual C++ input. Ubuntu GCC 13.3 C++17
-O3 -fPIC -ffunction-sections produces one object without .llvm_addrsig.
Each provider links that object with -shared -Bsymbolic varying only
--icf. No outputs loaded or executed.

## Evidence and comparison

The six target RELATIVE addends at vtable +32 lead to six distinct
FDE-bounded invokers. Target file offsets subtract 4096 for text and zero
for RELA. The 34-byte methods at 0x5eab230, 0x5f1f970, 0x602eae0 and
0x6049800 are identical including their indirect jumps. At method +11
the receiver loads from state +24 and the adjustment from +8. Replay
checks both instructions, correcting the reversed offsets in the previous
packet's prose. Controls at 0x5df76f0 and 0x61d3cc0 have different
signatures and lengths (38 and 17).

Each link independently resolves six vtable slots by their ELF relocations,
checks the corresponding symbol addresses and sizes, and compares full raw
bodies at section-derived file offsets. One-bit changes to each slot target
and each first opcode reject. No masks. Absolute DSO placements differ.
Distinct bytes below count each linked address once.

| Provider | ICF | Distinct destinations | Distinct body bytes | Collapsed pairs |
|---|---|---:|---:|---:|
| gold 1.16 | none | 6 | 191 | 0 |
| gold 1.16 | safe | 3 | 89 | 6 |
| gold 1.16 | all | 3 | 89 | 6 |
| rustc 1.95.0 LLD 22.1.2 | none | 6 | 191 | 0 |
| LLD | safe | 6 | 191 | 0 |
| LLD | all | 3 | 89 | 6 |

## Results and limits

All six logical body comparisons pass in every link. Only three builds
retain the target identity relationships. Safe mode is provider-dependent
for this GCC input. The earlier range-icf LLD result alone cannot establish
that property for gold. This test excludes three recipes for these inputs
only. The node's actual provider, executable link, visibility, archive
extraction and keep-unique constraints remain open. No additional byte
registrations or gate requested. Next compare PIE links with real
libstdc++ imports and the same vtable endpoints.
