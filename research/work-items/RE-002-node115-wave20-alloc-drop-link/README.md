# RE-002 · Rust allocator, copy and unwind calls in Wave 20

The [linked release output](linked-code.bin) matches all 271,954 bytes
in 1,356 complete .text FDEs of Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [record list](linked-comparison.json) uses the original Wave 20
IDs from `89c90ff4a905403e50b34e2b739516c263c65c4d`. It distinguishes
the compiler symbol used in this replay from the prior census symbol.
This packet is independent of the earlier pre-Wave-20 Rust placements.

| Prior census | Crate | FDEs | Equal before | Equal after |
| --- | --- | ---: | ---: | ---: |
| Unattributed B | core | 489 | 67,188 | 71,758 |
| Unattributed B | alloc | 390 | 124,137 | 130,395 |
| Unattributed A | core | 349 | 46,899 | 50,697 |
| Unattributed A | alloc | 128 | 18,084 | 19,104 |
| Total | | 1,356 | 256,308 | 271,954 |

## Source and address witnesses

The [replay](rebuild.py) compiles the locked
[unattributed B harness](../RE-001-node115-wave20-unattributed-b-census/harness/)
using rustc 1.95.0, release ThinLTO, overflow checks and saved compiler
objects. The accepted functions include drop glue, VecDeque copying and
shrink guards. All 879 B entries retain the exact source symbol after
stripping a terminal numeric LLVM suffix. The 477
[unattributed A](../RE-001-node115-wave20-unattributed-a-census/windows.json)
entries are layout matches from the same Rust crate under other symbols.
Every eligible full-section alias must agree on the complete original
instructions, relocation offsets, kinds, addends and referenced symbols.
The 88 distinct unlinked body hashes represent repeated monomorphizations.
These placements leave the target's branch-specific type names unknown
and make no first-party attribution.

The [allocator replay](../RE-002-node115-alloc-vector-link/rebuild.py)
checks each native helper's original evidence and the unique complete
FDE of the recompiled rallocx wrapper. Named GLOB_DAT slots supply memmove,
memcpy and memcmp. RELATIVE slots identify internal allocator calls. The
named jump slot and corresponding PLT stub locate the unwind call. The
replay fills 4,024 GOTPCREL fields and 202 PLT32 fields with the binding
minus four minus the field address, using only zeroed source operands.
Each output precedes its unmasked comparison to the prior FDE extent and
target digest. No target operand is copied or used in a search.
Redirecting every reference to the first symbol to a different import
slot causes all 1,356 comparisons to fail, changing 7,503 bytes.

Of 4,294 core, alloc and std census records, 1,246 lack an eligible
release source under these rules, 1,691 have unresolved references and
one has inconsistent relocation symbols. Their IDs remain in the
comparison. No finite-search result contributes to this packet.
Other target dependencies and whole-ELF equivalence remain open.

## Offline replay

```sh
packet=research/work-items/RE-002-node115-wave20-alloc-drop-link
python3 -B "$packet/rebuild.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_collections_monomorph_census_115 -v
```

Use `--evidence-root` for a separate research/work-items directory
containing both original Wave 20 inputs. A clean locked release build
and a separate earlier verifier build replayed identically with
`--deps` pointing to each x86_64-unknown-linux-gnu/release/deps. GCC
16.2.1 and 13.3.0 compiled the C wrapper probe. No captured program ran.
The Rust instructions retain the
[Rust copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
