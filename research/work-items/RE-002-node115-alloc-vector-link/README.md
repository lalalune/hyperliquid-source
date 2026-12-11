# RE-002 · Rust alloc vector growth, release and B-tree lookup

How many registered allocation functions can be placed from independently
identified imports, allocator entries and reserve callers? The rebuilt source
matches 80,975/80,975 instruction bytes in 296 complete FDEs. The same objects
before relocation agreed at 75,397 positions. All addresses are ELF virtual
addresses in Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Rust alloc method | Complete FDEs | Raw equal before | Raw equal after |
| --- | ---: | ---: | ---: |
| RawVecInner::finish_grow | 36 | 7,856 | 8,388 |
| Vec-family drop | 102 | 9,792 | 10,353 |
| Vec::from_iter specialization | 155 | 57,082 | 61,555 |
| B-tree search_tree and get | 3 | 667 | 679 |

This is dependency evidence for Foundation at baseline
`1be086991fa0c2cfed7c72961074473ba3140f56`. The [placement records](linked-comparison.json)
extend existing [collections census](../RE-002-node115-collections-monomorph-census/census.json)
IDs, whose suffixes encode each target's hexadecimal start VA. The census hash,
compiled symbol, full extent, SHA-256 and offset in [the linked archive](linked-code.bin)
bind each placement. The original census retains all unlinked comparisons.

## Independent addresses

The replay recompiles the original [locked Rust harness](../RE-002-node115-collections-monomorph-census/harness)
and reads the names of its ELF relocation symbols. Each of the 33 templates
must match a complete source FUNC section, its earlier unlinked hash and every
source relocation offset, type and addend. The 1,538 fields across these
placements use signed 32-bit x86-64 GOTPCREL or PLT32 calculations, with −4
addend. The final comparison masks zero fields.

* Named GLOB_DAT slots identify memcmp, memcpy and memmove. The jump slot for
  _Unwind_Resume identifies its PLT stub at 0x63f0a50.
* Five single-copy helper bodies from the [native library census](../RE-002-node115-native-libs-wave3-tls-census/README.md)
  are rechecked using their original object, FDE and declared relaxation rules.
  They identify _rjem_malloc, _rjem_mallocx, _rjem_realloc, _rjem_sdallocx and
  do_rallocx. The remaining _rjem_rallocx thunk is 11 bytes and fell below the
  earlier census cutoff. The replay recompiles jemalloc.c from the harness,
  verifies its one jump relocation to do_rallocx and places that jump at each
  candidate FDE. Only 0x635a790 agrees at all 11 bytes. The corresponding
  RELATIVE relocations in the GOT then identify all five allocator slots.
  These helpers receive no additional byte credit.
* A separate set of 220 Vec::from_iter bodies contains additional drop paths.
  Each has a source PLT32 reference to the same RawVecInner reserve symbol.
  The replay checks each held-out caller against its source template and follows
  the call to another complete reserve FDE with that source body. They receive
  no credit in this comparison.

The placement hypothesis for the 155 simpler Vec::from_iter functions is that
nearby specializations share the same reserve implementation. Before reading
the measured body's instructions, the replay requires at least two distinct
held-out callers within 4,096 bytes of its start and unanimous agreement across
all such neighbors. The qualifying groups have 2–15 witnesses each. Their
predictions give 52 calls to 0x231e050, 49 to 0x43bd910 and 54 to 0x5963a10.
All 155 predicted placements match exactly. The isolated 0x2ee6f90 case lacks
that evidence and remains excluded. This observed layout rule gives no
general guarantee about other compilation units or versions.

## Negative controls and replay

Substituting a different, independently verified copy of the reserve helper
broke each of the 155 direct-call comparisons. The other 141 bodies failed
when one symbol was redirected to another actual GOT slot. These controls
changed 1,003 positions across the 296 FDEs. The former masks and incomplete
comparisons of the helpers remain separate from these exact function matches.

Two clean release builds used Rust 1.95.0 (59807616e, LLVM 22.1.2), ThinLTO,
optimization level 3 and overflow checks, with the Cargo.lock-pinned packages
available offline. GCC 16.2.1 and Ubuntu GCC 13.3.0 both reproduced the helper
thunk from the same tikv-jemalloc-sys 0.6.1 source. GNU objdump 2.47 verified
its relocation. Only the Rust alloc sections are distributed. They retain the
[Rust copyright](../RE-002-node115-std-census/rust-COPYRIGHT) and
[MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).

```sh
packet=research/work-items/RE-002-node115-alloc-vector-link
python3 -B "$packet/rebuild.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_collections_monomorph_census_115 -v
```

A saved Cargo build with the original save-temps setting can be reused by
passing its x86_64-unknown-linux-gnu/release/deps directory as `--deps`.
Both clean builds reproduced the following SHA-256 output.

```text
2ee459a958d86439220d7f9e7a47138a3e999e034e6cf7eb19a0075821909c99  linked-code.bin
710f6cbf025e5f5d7b8fd4c88ca5efd290ad73535f15d65d1aa14a251ea97411  linked-comparison.json
```

The target is only read statically. The allocator library link, unplaced
VecDeque growth calls and other allocations remain open.
