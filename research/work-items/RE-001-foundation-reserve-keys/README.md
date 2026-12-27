# RE-001 #3906 — What does the reserve-key collector read?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `540456efba8cb704a9b9614bd9c6be8e1917f581`. Checked
overlaps through `807ef31987294b680d43fd5479daa599a665f3a6`.
Addresses are ELF virtual addresses with exclusive ends. Static analysis
and offline Rust compilation only.

## Observations

The [profiled read](../RE-012-node115-agy-infoapi-profiled-reads-1/README.md)
at 0x2a3c600 passes a 72-byte borrowed map iterator, state +0x90 and state
to 0x2cfcc30. [census.py](census.py) verifies both call sites at 0x2a3c93e
and 0x2a3cbfa and the two captured references. The map constructor copies
the 88-byte adapter and calls 0x2373760 at 0x2cfcc79. The E8/E9 search
covers .text, re-decodes each candidate from the caller FDE start, and
finds that one direct site. Indirect callers remain open.

[probe.rs](probe.rs) compiles the complete 0x2373760..0x2373c50 body as
`alloc::vec::spec_from_iter_nested::SpecFromIterNested::from_iter`, with
two iterator adapters over the repository's borrowed L1Map iterator.
The first extracts a 64-bit key. Ring tag 2 steps by 184 bytes. The
B-tree iterator at 0x238aaf0 advances over 176-byte values and returns
the key address in RAX. Neither path passes the value to the callbacks.

| Operation | First key | Later keys | GOT slot | Destination |
|---|---|---|---|---|
| Classify, return unused | 0x23737e8 | 0x2373b57 | 0x64e4ec8 | 0x3c07600 |
| Construct payload | 0x23737ff | 0x2373b75 | 0x64e5080 | 0x2f0f3b0 |

The classifier gets metadata +0x48 and the key. The second callback gets
the key, state +0x670 and the metadata view, in addition to return
storage. At 0x2f0f7a4 the callback writes tag 2 on a missing row. The
collector compares against 3 at 0x237386d and 0x2373bdb. A tag 2 row
survives. The model uses a three-way tag and 88 opaque payload bytes
which may be uninitialized. The nominal types and meanings of the other
tags remain open.

The output has a 64-bit key followed by 96 payload bytes, consistent with
the [deduplication step](../RE-010-node115-l1map-dedup-row104/README.md)
at 0x2319890. The empty plan returns alignment 8. The nonempty plan
starts with at least four rows, checks capacity against
`isize::MAX / 104` (0x13b13b13b13b13b), and hands element size 104
and alignment 8 to reserve. A later callback failure frees the partial
vector and resumes unwinding. Neither callback body nor its financial
logic is a reconstruction claim here.

## Code and controls

| Function | Profile | Bytes | Raw equal | Equal outside fields | Fields |
|---|---|---:|---:|---:|---:|
| 0x2373760 collector | collector | 1264 | 1219 | 1216 | 12 |
| 0x238aaf0 tree next | collector | 551 | 535 | 535 | 4 |
| 0x231e050 reserve | default | 142 | 130 | 130 | 3 |

Only the first row adds code credit, under Foundation dependency
`rust-alloc`. Both helpers already have owners. [bodies.bin](bodies.bin)
is the unmodified collector STT_FUNC. The complete [comparison](census.json)
stores both helpers, negative builds, object hashes, relocations, target
hashes and unwind data. Each PLT32, PC32 or GOTPCREL field is four bytes
with addend -4. The verifier checks the opcode, symbol role, field value,
exact linked displacement, GOT relocations, _Unwind_Resume PLT import and
the two compiler Locations in navigate.rs (534/47 and 161/36).
It follows the reserve call to 0x231dc90 and stops there. No other FDE
matches this collector outside the declared fields.

The collector build disables LLVM's post-register-allocation copy sinking.
With the pass enabled, the allocation-failure block moves to the end and
the collector grows to 1,278 bytes. That default profile reproduces
reserve, where the collector profile differs in 17 non-field bytes.
The keys-only consumer keeps final object alignment padding out of the
collector FDE. No single linked build or original flag set is inferred.
Moving the state view by eight bytes changes only offsets 125 and 1024.
Omitting the classifier produces 1,236 bytes. [Code controls](offline.log)
reject all 15,656 single-bit mutations, 19 displacement changes and
12 range changes across all three bodies. Swapping the callbacks also
fails even though a masked comparison would pass.

[placement.py](placement.py) verifies the object CFI and complete LSDA
before using the declared link layout. It calculates the CIE back-reference
to 0x103d604 and PC-relative code and LSDA displacements at FDE offsets
4, 8 and 17. The 84-byte FDE at 0x10fe2a0 and 24-byte LSDA at 0x213b24
match raw, with 96 unchanged compiler bytes and 12 calculated link bytes.
[Placement records](placement.json) preserve the layout inputs and field
values. [Data controls](placement.log) reject 864 bit changes and four
shifts. Shared CIE and helper records are excluded.

## Reproduction

Run from the repository root on Linux x86-64 with Python 3.12.3,
pyelftools 0.33, Capstone 5.0.7 and rustc 1.95.0
(`59807616e1fa2540724bfbac14d7976d7e4a3860`, LLVM 22.1.2).
The L1Map input has SHA-256
`58b0a77b87d5cbdcbfb3f8f8412b5c1dbb7eebf6d69278c8fc775e26cd9a41e4`.
[build.sh](build.sh) compiles directly with ThinLTO, four codegen units,
overflow checks and threshold 180. It keeps objects with a no-op linker.
The allocator declaration in [jem.rs](jem.rs) is a compile-only MIT
model based on RE-002-node115-alloc-ring-row-units. The separate
[Rust tests](rusttest.log) use a system allocator and synthetic callbacks
to check tag 2, missing and wrapped rows, multi-level trees, callback order
and unwind boundaries. The captured node is only read as an ELF file.

```sh
p=research/work-items/RE-001-foundation-reserve-keys
d=$(mktemp -d "$PWD/work/reserve-keys.XXXXXXXX")
export PYTHONDONTWRITEBYTECODE=1
sha256sum src/node115-base/src/l1_map.rs
bash "$p/build.sh" "$d"
python3 "$p/census.py" --objects "$d" --delta "$d/rows.json"
python3 "$p/placement.py" --delta "$d/data-rows.json"
python3 tests/test_foundation_reserve_keys_115.py -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Both build passes reproduce all 16 selected crate objects. This is a
bounded collector result with no milestone or whole-ELF claim. The next
question is whether the second callback can be reconstructed with all
tag-dependent stores and its additional lookups.
