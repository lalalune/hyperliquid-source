# RE-002 #11389 · Does one owning row support both descending sort paths?

Foundation, rust-core / rust-alloc. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e0d932db311614b93792904059682cbb8e3a972e. Static ELF VAs.

## Observation and reconstruction

The previous unwind trace bound the short call without rebuilding its
callee in a consuming sort-and-take probe. The FDE starting 0x2f10640
loads length from stack +88 and data from +80. Unsigned lengths 2..20
reach 0x2f10a3e with edx=1. Larger lengths take the drift branch.
At 0x2eda235 the current key comes from +40 and its predecessor from
-48. The sign selects bit complement for negatives or sign-bit set
otherwise. Unsigned predecessor >= current at 0x2eda266 skips movement,
including ties. Each advance adds 88. The inferred float interpretation
is compatible with these integer operations.

rank.rs combines the earlier Result head, a word, f64 and five words.
The temporary crate retains the allocator and Take entry points from
../take-88-guards and owner references from ../take-88-slice. The
select relocation at +134 identifies insertion_sort_shift_left in
the same build as from_iter_in_place and driftsort_main references.
The two CGU counts give identical results on both complete FDEs.

| Half-open VA range | Raw equal | Placed equal |
| --- | --- | --- |
| 0x2eda1b0..0x2eda31d | 365/365 | 365/365 |
| 0x2ed0380..0x2ed047b | 239/251 | 251/251 |

No masks. Only the pivot needs placement, three PLT32 self calls
using S+A-P. Per-byte flips, relocation omissions and ascending order
fail equality. The separately compiled system-allocator test compares
lengths 0..64 and limits 0..length+1 to total_cmp descending with index
tie break. It includes signed zeros, subnormals, infinities, repeated
NaNs and both head variants. Only rebuilt tests run.

## Reproduce

From root after make fde-index with Python 3.12, Capstone 5.0.7,
binutils 2.42 and Rust 1.95.0. offline.log includes flags, hashes,
target disassembly and both comparisons.

    d=research/work-items/RE-002-node115-i11389-a/take-88-rank
    python3 "$d/replay.py" | diff -u "$d/offline.log" -
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Controller can annotate the existing p05 float88 insertion and pivot
windows with the consuming probe. No new coverage or gate. The caller,
original row type, allocator and collector equivalence remain open.
Next compare the same build's drift and ownership callees.
