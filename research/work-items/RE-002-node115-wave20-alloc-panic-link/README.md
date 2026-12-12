# RE-002 · Rust cleanup paths in Wave 20

The [replay](rebuild.py) recovers the linked code of 415 complete .text
FDEs in Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All 70,236 [reconstructed bytes](linked-code.bin) match without masks.
The [raw comparison](linked-comparison.json) retains the original
Wave 20 identifiers at `89c90ff4a905403e50b34e2b739516c263c65c4d`.
No original target field supplies a binding or instruction.

| Crate | FDEs | Equal before | Equal after |
| --- | ---: | ---: | ---: |
| core | 410 | 64,248 | 69,621 |
| alloc | 5 | 567 | 615 |
| Total | 415 | 64,815 | 70,236 |

## Evidence and limits

Of 1,536 Rust records in [unattributed A](../RE-001-node115-wave20-unattributed-a-census/),
477 were already placed by the
[Wave 20 B harness](../RE-002-node115-wave20-alloc-drop-link/README.md).
This replay excludes them by ID. For the remaining 1,059 records it
checks 14 original locked A harnesses with rustc 1.95.0 release ThinLTO,
overflow checks and saved compiler objects. Successful records have 85
distinct source symbols. Only the trailing numeric LLVM suffix may vary.
Each symbol must match the original harness, unlinked instructions and
full relocation table. The type layouts are compiler witnesses. The
original application types and semantics remain unknown.

The [allocator checker](../RE-002-node115-alloc-vector-link/rebuild.py)
derives the jemalloc GOT slots from separately identified helpers and
the unwind PLT stub from its named jump slot. A further 166 calls require
`core::panicking::panic_in_cleanup`. The
[sysroot resolver](../RE-002-node115-sysroot-call-link/rebuild.py)
rechecks this distinct function in the earlier census including the
source object hash, target hash, FDE extent and relocation comparison.
It uses the sole RELATIVE slot for that helper. The other references
are 904 sdallocx, one realloc, one malloc and 290 unwind calls.
Only zeroed GOTPCREL and PLT32 operands with compiler addend −4 are
placed. Each signed displacement is the binding plus that addend minus
the field VA. The program then compares all bytes and the full FDE
extent. Substitution of the memcmp slot for the first symbol breaks
all 415 comparisons and changes 1,914 positions.

The record list retains 574 unresolved call or data references by FDE,
54 FDEs in other harnesses and 16 with missing or ambiguous source sections.
There are no finite-search results in this packet. Other specializations,
external library files and whole-ELF equivalence remain unresolved.

## Offline replay

```sh
packet=research/work-items/RE-002-node115-wave20-alloc-panic-link
python3 -B "$packet/rebuild.py" --objects work/target/w20-unattributed-a
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_collections_monomorph_census_115 -v
```

Omit `--objects` to build the 14 locked harnesses in a temporary tree.
This replay used existing A compiler outputs. The four thinlto harnesses
in this set used an explicit x86_64-unknown-linux-gnu target. The other
ten used the native host triple. A second replay with `--overlay`
selected matching profile outputs from the separate verifier for
w20a_sweep1, w7_stdlib_sort_btree_deque, w7e_btree_sort_grid2 and
w8c_btree_layout_drop_and_deque. A trial substituting alternate profiles
failed to find the original symbols for 289 entries from hl_w17_conc and
thinlto_sv2. The replay therefore requires the same explicit or native
target layout as the recorded build. Both matching-profile replays
agreed with GCC 16.2.1 and 13.3.0 used for the C wrapper. No captured
program ran. The Rust instructions retain the
[Rust copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
