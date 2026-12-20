# RE-008 #3926 · Which row is live at 0x5824812?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `edec7acc13e4dfcaf0a0574c2989b99e2e4d378e`. Addresses are
ELF virtual addresses. Function ends are exclusive. The node is read
as data only.

The [codec relocation audit](../RE-005-node115-serialization-relocation-audit/)
found one unregistered function at 0x57dbf80 among the destinations of
the serialization windows. The [header comparison](../RE-005-node115-serialization-header-inline-address/)
had already matched the isolated drop shape with a 400-byte payload.
The open question was which record owns this cleanup. The actual vector
reader, the pending value, its parent and the vector of shared buffers
now match together in one Rust link. The landing pad belongs to a
pending consensus response element.

## Ownership evidence

[ownership.py](ownership.py) checks the following paths in the capture.
The type names come from the [RE-008 message model](../RE-008-node115-consensus-identity-batch-16/source/messages.rs).
`Loaded` denotes the ownership layout. The unowned header tail remains opaque.

1. On selector 1 the consensus RPC reader at 0x4e05020 puts 0x5b56660
   in RDX at 0x4e05081 and calls 0x5824570. The [element reader](../RE-005-node115-serialization-signed-bundle/)
   reads the signature and header, passes the shared-buffer callback
   0x4e05f10 to 0x5824c60 and finishes with copies of 376 and 400 bytes.
2. The vector decoder saves RDX at stack +0x28. The indirect call at
   0x58246b4 writes a result to +0x58. If that call unwinds the landing
   pad is 0x5824821. If it returns an error the branch at 0x58246d7
   reaches 0x582476e, which releases prior rows via 0x5b50990. Neither
   failure owns another completed element.
3. On success the decoded value moves to +0x1e8. At full capacity
   0x5824723 calls `RawVec<Loaded>::grow_one` through slot 0x64ebb98.
   Its exception entry covers 0x582471e..0x5824729 and selects
   0x5824807. That pad passes +0x1e8 to 0x57dbf80 at 0x5824812.
   It then jumps to 0x5824824, where the code passes the vector at
   +8 to 0x57dd6f0. In the successful path 0x5824679 first copies
   400 bytes and 0x582467e records the new length. The pending value
   is outside that length until the copy completes.
4. The new FDE 0x57dbf80..0x57dc0b0 frees the vector of 32-byte
   digests, passes +24 to 0x57e26f0 and releases shared buffers at
   +376, with pointer and length at +384 and +392. Unwinding from
   parent release reaches 0x57e36f0 for those buffers. The two indirect
   calls at 0x57dbff9 and 0x57dc0a5 share the Arc slow path at
   0x5a8e7c0. The earlier-row loop uses a one-past pointer and accesses
   the corresponding fields at −400, −376 and −24. It calls separate
   copies of the parent and buffer helpers at 0x5b1fc50 and 0x5b231b0.

An unwind table establishes the cleanup path if a call unwinds. It does
not establish whether any production allocation failure can unwind.

## One typed build

[compile_probe.py](compile_probe.py) uses the existing MIT message types
through `Loaded`. The generic loop is the [owned-element decoder](../RE-005-node115-bincode-fork-owned-element-decoders/harness/bincode_fork/src/lib.rs)
with the [peer chain's variable-width scalar readers](../RE-005-node115-serialization-peer-chain/build.py).
The old loop harness modeled the middle of the row with an unrelated
heap-owning field. The new instantiation uses the consensus `Parent`
and `Vec<Arc<Vec<u8>>>`. The [roots](probe.rs) assert layout, keep
type-specific cleanup functions addressable and retain separate consumers
of the vector. [append.rs](append.rs) retains push and reserve in the
type-defining library. With push alone the initial growth helper measured
38 bytes. The reserve caller recovers the 100-byte growth helper and
233-byte finish routine in the same link.

[linked.py](linked.py) starts from the concrete vector symbol. It follows
the exact object symbol or local section for each child, checks the
resulting call or GOT binding in the local executable and separately
checks the corresponding #115 edge. All 21 matched extents have equal
CIE, personality, CFA, exception table and type entries in the object
and both linked images. The local and #115 varint tables use the same
block offsets. The decoder file name and refund line/column 93:13 are
supplied layout inputs. Both linked Location records are checked.

| Comparison | Bytes | Equal unplaced | Equal outside fields | Fields |
| --- | ---: | ---: | ---: | ---: |
| Pending row | 304 | 279 | 268/268 | 9 |
| All 21 matched functions, including the row | 4,700 | 4,372 | 4,284/4,284 | 104 |

[records.json](records.json) stores the complete unlinked bytes, hashes,
fields in `[offset, type, destination]` order, selected instructions
and both failed helper comparisons. Only zero PC32, PLT32 and GOTPCREL
fields of width four and addend −4 are placed. The value is the observed
destination minus the field address minus four. The [registered bytes](placed.bin)
are exactly the resulting 304-byte row. All other matched functions
were already registered. The probe proves a call relationship in a
real local link. Its load addresses differ from the capture.

**Counterexamples.** With rustc's default import limit the vector reader
still agrees outside its fields and the pending destructor is still 304
bytes, but 245 fixed positions in that destructor differ. The selected
build uses an import limit of 70. The deeper B-tree helpers 0x51dda90
and 0x524e570 have 766/938 and 14/849 unequal fixed positions in this
link. None are masked or promoted. The first has a different CFA
program. The second has terminal padding differences. Separate sysroot
registrations of those functions remain independent evidence.

## Reference inventory

[code-references.tsv](code-references.tsv) lists the 1,218 single-hop
references to .text across the 193 first-party codec FDEs, including
the TCP writer. There are 788 direct branches, 404 references through
relative GOT slots and 26 function address loads (21 distinct values).
The 44 distinct GOT slots also include the imports for 46 memcpy and one
memcmp call. There are 79 resume PLT calls. Every one of the 333 function
destinations starts an FDE. The previous registry already covered 332.
The [one added consensus entry](../../byte-windows/consensus-loaded-row-cleanup.json)
covers the remaining destination. Registry membership alone says
nothing about a callee's complete behavior or a transitive link.

## Reproduce and limits

Run from the repository root on Linux x86-64. Recorded on Ubuntu 24.04,
Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 (59807616e) and LLVM
22.1.2. Cache the existing peer-entry harness Cargo.lock for
tikv-jemallocator 0.6.0. The build uses edition 2021, overflow checks,
opt-level 3, v0 mangling, one codegen unit for the Arc and reader
libraries, sixteen for messages and four for the ThinLTO consumer.
Temporary files and the local allocator cache are under `work/`.

```sh
p=research/work-items/RE-008-i3926-loaded-row-cleanup
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_NET_OFFLINE=true python3 -B -u "$p/verify.py" --twice
python3 -B tools/run_tests.py tests --only test_loaded_row_cleanup_115.py
```

The initial run used `--write`. [Offline log](offline.log) includes
two builds. Only [independent Rust tests](cases.rs) execute. They use
a synthetic callback and weak references to count surviving buffers,
check lengths 0, 1, 2,621 and 2,622, and exercise malformed input, budget
overflow, callback error and unwind. A local capacity overflow exercises
unwind with a live pending value. No out-of-memory event is induced.

No gate change. The actual callback is bound statically. Its wire behavior,
the original compiler partition and the two deeper tree helpers remain
outside the joint comparison. The next question is whether those two
helpers can be reproduced together with both parent instances.
