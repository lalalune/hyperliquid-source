# RE-002 #11391 · Linux Rust startup into jemalloc

Foundation, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6d12cdaf5d1db8dfb2b10e78f413200ab9a46481.

## Reproduce

Use the sibling linux-lang-start-pairs locked inputs and offline Cargo
cache. The MIT replay builds three Cargo release binaries, each with its
own work/rt91 subdirectory (deps, prof, both). It executes none of them.
The prior direct rustc comparison did not follow the two cleanup edges.

    e=research/work-items/RE-002-node115-rocksdb-snappy-source-link/linux-lang-start-jemalloc
    python3 -B "$e/replay.py" >work/rt91.check
    cmp work/rt91.check "$e/results.txt"
    (cd "$e" && sha256sum -c MANIFEST.sha256)

Tool versions, CFLAGS, native defines, FDE bounds, hashes, raw bytes,
address fields and paired destinations are in results.txt. The first
version alongside the digest is Capstone. Native bytes retain the
[jemalloc license](../../RE-002-node115-jemalloc-source-link/JEMALLOC-LICENSE).
Use Ubuntu 24.04 GCC 13.3 and the listed Rust 1.95 release with bundled
LLD 22.1.2. Different link layouts may change unplaced bytes.

## Evidence

All addresses are ELF VAs. Main 0x2cef8f0 supplies RSI from the table
0x6440b48 and calls through a RELATIVE word resolving to 0x5c99970.
At +85 the runtime saves RDI and RSI to rbp-0x60 and rbp-0x68.
At +1193 it reloads RDI and RAX. The ff 50 28 call at 0x5c99e21
uses the third callback word at 0x6440b70, resolving to 0x292c5c0.
The result is sign extended from EAX to RBX. The adjacent +32 slot
aliases the same callback while +24 selects a distinct destination.
This extends gcc13-thread-entry with the actual dispatch instruction.

The first init_array relocation reaches 0x5ca55c0. Its stores and
the runtime stores at 0x5c99e07 and 0x5c99e12 select the same two
cells 0x6500000 and 0x6500008. Candidate symbols identify ARGC and
ARGV. Cleanup calls at 0x5c99fbb and 0x5c99fed resolve via a single
RELATIVE word 0x64df4a0 to 0x635de30. Its final jump at 0x635ded0
reaches 0x635c6d0. Both native destinations agree byte for byte with
the prior jemalloc-source-link placement (165 and 5973 bytes).
This separately checks the two existing records. No prior bytes
participate in compiling or normalizing the Cargo builds.

## Implementation and comparison

The default features remain enabled throughout. Each step adds one
tikv-jemallocator feature. All three complete linked Rust runtime
functions match 1389/1389 fixed bytes under the sibling's 90-field
rule. Raw counts are 1487, 1486 and 1487 out of 1749. All main and
init wrappers match 27/27 and 10/10 fixed bytes respectively.
For these wrappers only RIP-relative fields vary. The native entry
has two RIP fields, the R8 TLS immediate and an external tail jump.
Skip exactly four bytes per logged field. Check the complete source
symbols against readelf unwind bounds. No shorter body is padded.

| Cargo features added | sdallocx bytes | raw / fixed equal | default fallback bytes |
|---|---:|---|---:|
| none | 152 | different extent | 3364 |
| profiling | 165 | 155/165 and 149/149 | 4498 |
| profiling and stats | 165 | 155/165 and 149/149 | 4498 |
| node | 165 | reference | 5973 |

The replay rejects a changed first byte per equal extent, a shifted
native record offset and the neighboring GOT word for either cleanup.

## Results and limitations

The caller alone cannot select profiling here. Following its GOT edges
distinguishes default from profiling in this series. The entry cannot
separate the two profiled variants. Stats is active in the last native
header, yet its fallback still falls short by 1475 bytes. This leaves
the integrated build unresolved despite the prior isolated native match.
No new registration, runtime result, exact production profile or gate.

Next compare the actual jemalloc.c compiler invocations, generated
headers and archive members against the isolated wave2 sys probe,
holding the Cargo lock versions and feature set constant.
