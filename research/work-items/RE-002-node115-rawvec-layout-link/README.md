# RE-002 · RawVec allocation layouts and sysroot growth paths

Static Foundation dependency evidence for Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `1be086991fa0c2cfed7c72961074473ba3140f56`.

Can different compiler specializations account for the seven failed
finish_grow predictions in the [earlier VecDeque comparison](../RE-002-node115-vecdeque-growth-link/README.md)?
Yes. Independently compiling a second layout set reproduces the alternate
206-byte helper. The original 233-byte version remains a candidate.
Choosing the nearest complete same-symbol implementation predicts all
seven calls. Across 12 original censuses, 74 complete FDEs agree at all
7,895 instruction bytes with zero masked fields.

| Independent placements | FDEs | Equal before | Equal after |
| --- | ---: | ---: | ---: |
| Allocator slots for finish_grow | 7 | 1,218 | 1,304 |
| Nearest same-symbol finish_grow for grow_one | 51 | 4,827 | 5,100 |
| Single callee for other sysroot growth functions | 16 | 1,406 | 1,491 |
| Total | 74 | 7,451 | 7,895 |

The [comparison records](linked-comparison.json) retain the original
census IDs, every source archive's census digest, section hash, compiler
symbol and offset in [the linked archive](linked-code.bin). They cover
57 rust-alloc FDEs of 6,145 bytes and 17 rust-std FDEs of 1,750 bytes.
No prior matches or superseded predictions were removed.

## Why two builds

The [reserve exercise](reserve.rs) instantiates 41 byte array layouts with
alignments 1, 4, 8, 16 and 128, plus a u8 control. The size and alignment
pairs cover the compiler inputs indicated by the earlier unlinked object
sections. It uses push_front, push_back and reserve. The [push exercise](push.rs)
uses alignments 1, 4 and 8 and omits reserve. Both use the same locked
Rust 1.95.0 [collections build](../RE-002-node115-collections-monomorph-census/harness).
The two builds produce the same mangled finish_grow symbol with different
code. The smaller variant omits two alignment checks. Applying the same
four jemalloc GOT references reproduces 37 complete FDEs of 233 bytes
and four of 206 bytes. The smaller object also reproduces the source
hash of the [Wave 4 census](../RE-002-node115-thinlto-wave4-census/README.md)
at 0x1437270, 0x1455e60, 0x474e570 and 0x5c45bd0.

The 51 unlinked grow_one bodies come from the reserve build. Its object
relocations name precisely that finish_grow symbol and handle_error.
For each placement the replay selects the nearest validated finish_grow
by VA across both builds, rejecting ties. Of 51 predictions, 43 select
the 233-byte variant and eight the 206-byte variant. The latter include
0x1437200 and six previously deferred collection entries immediately
before 0x474e570. This is a section-level reconstruction across two builds.
It does not establish that one Cargo graph produces the whole link or
identify the original application's element types.

The [allocator comparison](../RE-002-node115-alloc-vector-link/README.md)
anchors the jemalloc slots. The [VecDeque replay](../RE-002-node115-vecdeque-growth-link/rebuild.py)
verifies handle_error from the sysroot census and its relative GOT slot.
The Linux system allocator uses the named malloc and realloc GLOB_DAT
imports. The remaining three finish_grow variants have one complete
match each in the checked .text FDEs. The std System grow_amortized
wrapper resolves to one of these and in turn anchors its grow_one caller.
Local STT_SECTION references are recovered from the actual compiler
section index, including extended ELF indices.

The unplaced case is `node115-thinlto-177256f`. Its nested gimli
finish_grow implementation does not match the 223-byte compiler section.
The surrounding grow_amortized FDE at 0x177256f uniquely reproduces the
original object outside its one relocation field. Its unique GOT
relocation supplies an address for two outer callers. Only those callers
receive byte credit. The unresolved helper remains in the report.

## Verification

The replay checks original unlinked bodies, SHA-256, original relocation
geometry and exact target FDE extents. The Wave 18 census omits target
body hashes, so the replay rechecks its original relocation comparison
against the digest-pinned ELF. Only zero PLT32 and GOTPCREL object fields
with addend −4 receive the signed x86-64 relocation calculation. The
final comparisons use complete bytes. Substituting a different real
helper or slot fails in every case, changing 223 positions in total.

Rust 1.95.0, ThinLTO, x86_64-unknown-linux-gnu, release optimization level
3, overflow checks, offline locked Cargo and saved intermediate objects
were used. GCC 16.2.1 and Ubuntu GCC 13.3.0 reproduced the jemalloc thunk.
The [Rust copyright](../RE-002-node115-std-census/rust-COPYRIGHT) and
[MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT) cover the
distributed Rust sections.

```sh
packet=research/work-items/RE-002-node115-rawvec-layout-link
python3 -B "$packet/rebuild.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_collections_monomorph_census_115 tests.test_thinlto_wave4_census_115 -v
```

Saved builds can be used by passing their respective
x86_64-unknown-linux-gnu/release/deps directories to `--reserve-deps`
and `--push-deps`. The replay produced the following SHA-256 output.

```text
833ea59d4f8397d95a29fb74c763a3778d74d1e804ee3075cf193d524af5be3e  linked-code.bin
5af81c137387e364798799ec93b55d34e17c4523d6a661a2de695e85c2173f33  linked-comparison.json
```

No captured program was executed. The original dependencies outside this
cohort, allocator internals and complete ELF layout remain unresolved.
