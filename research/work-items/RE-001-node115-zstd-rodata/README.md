# RE-001 #3929 · Zstandard switch bases and static tables

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, native-libraries dependency. Baseline
`591b08e54dd87fe459f0c33d267f03e37391d7d3`. This checks which instruction
each signed jump-table cell selects and registers one contiguous .rodata
comparison. All addresses are unrebased ELF VAs.

## Evidence

The [source link](../RE-002-node115-zstd-source-link/README.md) already
reproduced the [compiled data](../RE-002-node115-zstd-source-link/linked-rodata.bin).
It did not register that data. We rebuild the pinned zstd-sys 2.0.13+zstd.1.5.6
objects, check the earlier code, table and comparison hashes, and replay
the data link against the registered functions. Source section order,
placement, compiler options and [license](../RE-002-node115-zstd-source-link/ZSTANDARD-LICENSE)
are inherited from that packet.

All 162 non-merge sections have references in raw-equal native windows.
[Records](records.json) give the consumer VA, instruction VA, instruction bytes
and offset within the input section for each of 403 RIP-relative references
in 113 functions. The 60 switch sections contain **123 distinct bases**.
28 sections have multiple bases. The section at 0x980e20 has two LEAs in
the function at 0x6211a10. At 0x6211a3f the bytes `488d15daf376fa` select
0x980e20. At 0x6211a73 the bytes `488d1542f576fa` select 0x980fbc, 412 bytes
later. The 104th cell is the first case at that second base and lands at
0x6211ac8. Section 0x982e6c has three bases, selected by instructions at
0x628e079, 0x628e82c and 0x628ed1f. Its consumer's earlier Zstd build had
an unresolved BSS reference. The present registry supplies a raw-equal
consumer, without establishing that original BSS binding.

## Implementation and controls

The comparison covers [0x980c84, 0x986260), also the file offsets.
Of 21,980 bytes, 926 are internal alignment fill and 4,608 are statically
linked switch entries. The rest are other compiler data. Input sections are
aligned and appended in the prior source order. Each zero-initialized PC32
word becomes S + A − P using the placed source code symbol, object RELA addend
and field VA. Offset values are signed little-endian. No target cell supplies
a replacement word. All code placements and the start of the run are inherited
layout hypotheses. The previous link located that start with a switch anchor.
This is a comparison at that layout, with zero dynamic fields and zero masks.

The split at each referenced switch base is inferred from the text operands.
For every cell the signed displacement plus the nearest preceding or equal
base must point to a decoded instruction start within the referencing function.
All 1,152 cells pass, with 869 distinct destinations. Using each section start
as the only base changes 504 destinations. Shifting the block four bytes in
either direction fails equality. First, middle and last single-bit mutations
produce exactly one differing offset each. See [offline output](offline.log).

## Reproduce

From the repository root with work/ present, Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7, Ubuntu GCC 13.3.0-6ubuntu2~24.04.1, GNU binutils 2.42 and
Cargo/rustc 1.95.0. Use the ten archives from the locked manifest below.
The optional fetch only populates the cache. Builds are offline, release,
four jobs. No captured binary runs.

```sh
m=research/work-items/RE-002-node115-native-libs-wave2-census/zstd2013-156
cargo +1.95.0 fetch --locked --manifest-path "$m/Cargo.toml"
cache=$(dirname "$(echo ~/.cargo/registry/cache/*/zstd-sys-2.0.13+zstd.1.5.6.crate)")
w=research/work-items/RE-001-node115-zstd-rodata
(cd research/work-items/RE-002-node115-zstd-source-link && sha256sum -c MANIFEST.sha256)
python3 -B "$w/replay.py" "$cache" >work/zstd-rodata.log
cmp "$w/offline.log" work/zstd-rodata.log
(cd "$w" && sha256sum -c MANIFEST.sha256)
python3 tools/run_tests.py --only test_node115_data_windows.py
make catalogue-check
```

Registration used this replay with --register followed by make catalogue.
The [data shard](../../data-windows/dep-native-libraries-zstd.json) references
the existing binary directly. Two fresh builds agree. No duplicate code or
data credit. Shared merge constants, helper closure, the eight earlier
unresolved code placements, runtime reachability and whole ELF identity remain
open. No gate change. Next isolate non-overlapping merge constants by checking
each source operand against its registered window.
