# RE-001 #3929 · Recursive cleanup of snapshot children

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 14aeaea01a0167bdf4e4b73100f53326d75811aa plus the accompanying
[writer comparison](../RE-001-node115-blake3-buffer-drop/). Foundation
allocation, rust-core dependency. Which destruction paths connect the
child iterator and the buffered BLAKE3 writer? Static evidence only.
No gate change.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, LLVM 22.1.2,
Python 3, pyelftools 0.33 and Capstone 5.0.7. If needed, populate the
Cargo cache with `cargo +1.95.0 fetch --locked --manifest-path` followed
by the Cargo.toml path of each harness below.

```sh
p=research/work-items/RE-001-node115-snapshot-child-drops
python3 -B "$p/census.py" > work/snapshot-child.log
diff -u "$p/offline.log" work/snapshot-child.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

The replay builds BLAKE3 1.7.0 with ArrayVec 0.7.8 from
`RE-009-i3923-abci-lthash-entry-link` and tikv-jemallocator 0.6.0 and the
control BLAKE3 1.7.0 with ArrayVec 0.7.9 from
`RE-010-node115-l1-shared-hash-byte-matches/harness`. Both use locked
offline release builds. No final link or execution of the probe or node.
Use `--generate --register` and then `make catalogue` for initial registration.
The input hashes, options, retained object hashes, raw mismatch offsets,
RELA fields, call bytes, addresses, frame records and results are in
census.json. bodies.bin contains the three compiler sections in record order.

## Observations

All addresses are ELF VAs. The two complete FDEs match S3 rows 15 and
48 with empty attribution. At 0x141c028 the optional path tests the
first qword for 0x8000000000000001 and returns immediately on equality.
Both functions distinguish 0x8000000000000000 as the boxed variant.
The pointer at +8 is passed to 0x141b0e0 at 0x141abf8 and 0x141c04c.
The other variant walks length at +16 with a 24-byte stride. It skips
absent children. The only direct inbound references to 0x141abd0 found
by the .text rel32 scan are the recursive calls at 0x141ac6b and
0x141ad21 and the optional path at 0x141c0bb and 0x141c171. These
pairs cover normal iteration and remaining elements during unwinding.

The two calls into 0x141c010 are at 0x141c1bd and 0x141c20c in
0x141c180, the iterator cleanup seen in
[the tree walk](../RE-008-abci-hash-tree-115/). This build matches the
192-byte iterator drop with all six references checked, including both
calls to the optional specialization. The iterator already has a window
in RE-002-node115-harness-rematch-05 and receives no additional credit.
The writer section equals the compiler body in the writer comparison.

## Implementation and comparison

probe.rs uses ordinary drop glue, an optional child in a transparent
wrapper and distinct parent and child types with the same layout. These
are inferred representatives. ThinLTO with 16 units and an LLVM inline
threshold of 275 retains the two recursive calls while inlining the
absence tests. The choice of types and threshold models code generation.
The original names, type boundaries and build flags are unknown.

| Start | End exclusive | Raw equal | Equal outside RELA | LSDA bytes |
| --- | --- | --- | --- | --- |
| 0x141abd0 | 0x141ad2e | 316/350 | 314/314 | 36 |
| 0x141c010 | 0x141c17e | 330/366 | 330/330 | 36 |

Two builds gave identical probe objects. Each root has one masked FDE
match and nine four-byte PLT32 or GOTPCREL fields with addend −4.
Direct references are checked against the selected object symbols.
The GOT references use 0x64df4a0 → 0x635de30 for sized deallocation
and 0x64df4c0 → 0x1680cab for panic in cleanup. The PLT stub at
0x63f0a50 imports _Unwind_Resume. CFI comparison excludes CIE pointers,
placement and trailing zero padding. The LSDA bytes match exactly.
Controls reject truncation, a flipped bit at each unmasked byte, each
redirected field and damaged CFI or LSDA.

The earlier plain recursive Vec probe with ArrayVec 0.7.9 produced
252 and 268 bytes. With this probe that lock gives 318 bytes for each.
ArrayVec 0.7.9 skips clear for elements without drop glue. With 0.7.8
the compiler retains the conditional length clear at +176 in the
0x798-byte boxed writer, visible at 0x141ac11 and 0x141acbf on the
normal and exceptional paths. This distinguishes drop behavior without
uniquely identifying the captured dependency version. No linked image,
allocator or panic implementation, CIE personality, indirect caller
closure or first-party identity is claimed. Next trace how the tree walk
initializes the iterator range before calling the cleanup.
