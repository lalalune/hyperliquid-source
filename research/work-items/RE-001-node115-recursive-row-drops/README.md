# RE-001 #3929 · Recursive vector and paired-tree row cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9f757598e451611aa7126ef988a698cb2985461c. Foundation allocation.
Question: which Rust dependency destructors account for three empty-attribution
S3 extents? Partial static comparisons only. No gate requested.

## Reproduce

From the checkout root with rustc 1.95.0, Python 3, pyelftools and Capstone:

```sh
p=research/work-items/RE-001-node115-recursive-row-drops
python3 -B "$p/census.py" > work/recursive-row.log
diff -u "$p/offline.log" work/recursive-row.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

The replay uses the locked RE-008-alt-global-votes harness only to build
tikv-jemallocator offline, then compiles probe.rs twice with ThinLTO and
16 units, retaining the compiler objects with a no-op linker. No node or
probe execution. census.json records compiler version, flags, input hashes,
the two-build comparison's object hashes, relocation symbols and offsets,
decoded destinations, raw differences, caller instructions, frames and LSDA.
bodies.bin holds compiler section bytes at the recorded offsets. For regeneration
use the same script with --generate --register and run make catalogue.

## Observations

All ranges are half-open ELF virtual addresses from decoded FDEs. The three
ends also agree with the S3 ledger and compiler STT_FUNC sizes.

| Range | Caller and behavior | Raw | Outside RELA |
|---|---|---:|---:|
| 0x141aa00..0x141aaf1 | 0x141a250 calls at 0x141a7e0, 0x141a806 and 0x141a887. Loop stride 48, byte predicate at +8, recursive calls at 0x141aa51 and 0x141aae4 on the vector at +16. | 217/241 | 217/217 |
| 0x141bf00..0x141c001 | 0x141a873 passes rsp+128 on cleanup. Tag 1 at +8 selects the vector at +16. Both 0x141bf61 and 0x141bff4 call the preceding function. | 233/257 | 233/233 |
| 0x2329980..0x2329a34 | 0x2314b37 calls before freeing capacity times 112 at 0x2314b48. Four further calls at 0x29f0a36, 0x2ac8c17, 0x2ca9f47 and 0x2cab967. Two byte buffers followed by calls on offsets 64 and 88 to 0x24722c0. | 151/180 | 148/148 |

## Inference and controls

Rust core drop_in_place for Vec<Entry> and Outer reproduces the first two.
The transparent Child wrapper lets rustc inline the outer loop while keeping
the recursive callee. Direct Vec<Entry> in the outer variant gave 209 instead
of 257 bytes at 16 units. Rust alloc Vec<Row>::drop reproduces the third.
The probe uses String pairs and BTreeSet<u64> representatives. Only layout
and drop behavior are inferred. The types and original field names are open.

Only four-byte PLT32 and GOTPCREL displacements from object RELA with
addend -4 are excluded. All 20 destinations are checked, including the
recursive back edges, jemalloc and panic GOT slots and the resume PLT entry.
Each unmasked byte and each destination gets a one-bit negative. Truncation,
LSDA and CFI mutations must fail. CFI comparison excludes frame addresses
and terminal zero padding. The 0x2eea9c0 shape calls different helpers and
gets no credit here. The wrapper 0x2314b30 and unwind row drop 0x2310630
match as supporting comparisons only. Both already have registered windows.

The candidate tree destructor at 0x24722c0 differs in 14 non-field bytes
despite equal 730-byte extents. Its mismatch is retained without credit.
The next question is which compilation context reproduces the instruction
ordering in that helper. Caller bodies, indirect callers, type identity,
other data and vtables, linked exception metadata, full dependency scope
and whole-ELF identity remain open.
