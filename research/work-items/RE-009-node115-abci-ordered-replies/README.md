# RE-009 #3923 · Ordering ABCI action replies

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Build base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. The three imported
Rust files are unchanged at `35e1f98ed210f6f29a098700b47c42a10d8479a0`.
All addresses are ELF virtual addresses. The node was read offline.
Only independently compiled Rust tests ran.

## Result and ownership

The two application functions consume an ordered map of replies after
pairing indexed 32-byte prefixes with outcome vectors. Both dispatch to
the same complete 2,156-byte FDE at `0x5b785d0..0x5b78e3c`. The decoded
direct references across `.text` are calls at `0x5a05591` in `0x5a04e40`
and `0x5a06d9b` in `0x5a06600`. Neither caller is part of this window.
The [inventory](../RE-009-node115-abci-function-inventory/inventory.tsv)
had this as a library lead. The matching compiler symbol is
`alloc::vec::spec_from_iter_nested::SpecFromIterNested::from_iter`.
The [window](../../byte-windows/abci-ordered-replies.json) therefore
records component `abci` and dependency `rust-alloc`. No first-party
window or milestone is claimed.

The [collector](probe.rs) uses the repository's `L1Map` and existing
[reply shape](../RE-009-node115-abci-batch-fold/probe/up.rs).
The [iterator](grouping.rs) owns either a ring or a tree. A ring row
at `0x5b78628` is 64 bytes, with an eight-byte key followed by a
32-byte prefix and a vector. The tree path at `0x5b7867c` reads keys
separately and indexes 56-byte values. The collector removes the key
and moves each prefix and vector into a 56-byte output row. It obtains
the lower bound from the remaining iterator length and uses an initial
capacity of at least four rows for nonempty output. The parent supplies
72 bytes of iterator state, a zero index and a pointer to its borrowed
header slot. Checked increments use the compiler Location for
`library/core/src/iter/adapters/enumerate.rs` line 82 column 9.
The release code has no observable check of prefix or key against the
header. The debug assertions in the probe model one possible reason for
the capture. They do not establish the original closure or its checks.

## Comparison and limits

[collector.bin](collector.bin) is the unedited ET_REL function from
rustc 1.95.0 ThinLTO. Two clean builds returned SHA-256
`fdadfd1af2de105df4bb084f7167ae63e5dd0f2aed0b3aacfa42376a77439927`.
The [records](records.json) retain the raw count of 2,020/2,156 and
all 39 genuine four-byte relocation fields. All 2,000 other bytes
match. The verifier checks the destination of every field, including
37 calls, the two references to one panic Location, GOT targets and the
unwind PLT stub. The complete decoded body has 443 instructions.
CIE, CFA program, personality and LSDA match, including all 16 entries.

Seven of eight local helper bodies also match outside their own
relocations. The deque destructor has different CFA padding. The
compiler's `dying_next` at 938 bytes has a different block order and
CFA program from `0x51e62a0`. The verifier separately checks the fully
linked body from the [existing tree proof](../RE-002-node115-wave20-mono-link/)
at that address. The eight helpers remain separate windows. This check
does not close every nested call, the allocator implementation, exact
application types or whole-ELF placement.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0
(`59807616e1fa2540724bfbac14d7976d7e4a3860`, LLVM 22.1.2), Python
3.12.3 and Capstone 5.0.7 run

```sh
P=research/work-items/RE-009-node115-abci-ordered-replies
bash "$P/run.sh"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) records the compiler arguments, including 16
codegen units, v0 symbols, checked overflow and the sysroot path remap.
The probe uses the existing
[allocator ABI](../RE-009-node115-abci-round-outcome-map/probe/alloc.rs)
for object generation. Tests use the normal Rust allocator. No Cargo
dependencies or captured execution are needed.

The [offline run](offline.log) passed six tests, including empty ring
and tree inputs, a split deque, reversed insertion through promotion,
multi-level tree traversal and unchanged owned outcome-vector pointers.
The verifier rejected 2,156 individual code changes and 205 changes
to unwind bytes. Compiling without overflow checks gave 1,726 bytes.
One remaining question is which compilation context reproduces both
the collector and the tree helper in a single build.
