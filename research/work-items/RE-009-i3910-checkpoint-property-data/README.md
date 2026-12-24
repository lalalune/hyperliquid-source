# RE-009 #3910 · Checkpoint property data and exception tables

Storage. Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source baseline 20fb72a422. All addresses are ELF virtual addresses.
Static reconstruction only. No acceptance gate requested.

## Evidence

[The property reconstruction](../RE-009-node115-rocksdb-checkpoint-properties/)
supplies the Rust sources, locked Cargo graph and hypotheses for 28 complete
functions. This comparison follows the new object files into eight panic
Locations and their paths, the property keys, and the checkpoint error
strings. It also checks frame descriptions and exception tables against
the captured ELF. [windows.json](windows.json) records the data offsets,
addends, text, placement inputs and unwind bytes. [data.bin](data.bin)
is assembled from the Rust object sections in window order.

The EVM checkpoint branch at 0x1693056 skips property collection for a
completed destination. On the other path the target builds three borrowed
strings on the stack. Four Rust checkpoint_evm specializations reference
a 48-byte constant array instead. Each has three R_X86_64_64 references
at 16-byte intervals with lengths in the following words. Only their
referents are compared. No array or checkpoint_evm text is credited.

| Target LEA | Literal | Length | Property |
| --- | --- | --- | --- |
| 0x169306a | 0x47b310 | 31 | rocksdb.cur-size-all-mem-tables |
| 0x169307f | 0x47b32f | 25 | rocksdb.block-cache-usage |
| 0x1693097 | 0x47b348 | 27 | rocksdb.size-all-mem-tables |

The calls at 0x1693117 and 0x1693124 select 0x16941e0 and 0x16957a0.
The first collects a nested map, the second disposes of it. The outer
fold 0x16991e0 references 0x6408a60 and 0x6408a30 at fields +588 and
+603. The destructor references 0x6408a48 and 0x6408a78 at +1256 and
+1271. These four 24-byte records point to 0x43a956, the full compiler
path ending in btree/navigate.rs. They distinguish forward navigation
(534:47, 161:36) from destructive iteration (600:48, 198:39).

Both bulk insertions 0x16914d0 and 0x1691e20 reference the same
btree/node.rs records at 0x6408910, 0x6408928, 0x6408940 and 0x6408958
and the path at 0x4344f8. They also share three assertion messages
at 0x47b2d0, 0x4585c0 and 0x47b2e9. The 35-byte creation failure
message at 0x47b42b has an interior reference at 0x47b43b from
0x1697060+212. Addend +12 instead of -4 accounts for that 16-byte
offset. Count the full literal once. The CString conversion template
at 0x432965 comes from 0x1696e00. Existing property conversion
templates at 0x43076d and 0x434747 remain controls.

## Shared configuration dispatch

The [core hub](../RE-009-node115-core-hub/) also uses the table between
these Location groups. RIP-relative address pairs at 0x1692969 and
0x1692a69 in the fast and slow directory helpers and 0x4e341ef in the
core constructor select 0x6408970 and 0x6408998. The three calls use
0x64df9f0 → 0x5c87d50. Two other pairs at 0x57c45a0 and 0x5a00a30
use the same addresses. Count the shared data once as rust-std.

[once.rs](once.rs) models an 80-byte configuration with a String at +24.
The first field and trailing words are layout assumptions.
As a control against [RE-015](../RE-015-i3909-data-init-unwind-closure/),
the replay checks the directory helpers' loads through 0x64e0918,
their Once test at +80, and their address adjustment by 24. The cell
at 0x64f06c0 has initial state 3 and points at 0x17785f0. Its call
at 0x1778621 passes the stack base as return storage for 0x17780c0.
At 0x17786b0 the initializer copies those 24 bytes to output +24.
A reversed pair of method addresses fails the slot check. The home accessor supplies the table and Location references. Its emitted
40-byte table has no drop, size and alignment eight, and two absolute
references at +24 and +32. The FnOnce shim at 0x1692c30 and closure
at 0x1692b80 each reproduce 90/102 raw and 90/90 outside three RELA
fields. The unplaced bodies are equal. After placement their operands
differ, so the table order relies on the Rust relocation roles and the
earlier core hub binding. Both reference 0x64089b0 and call through
0x64df830 and 0x64dffd0 on missing or poisoned initialization.
The two Location records share 0x44e31f, std/src/sync/once.rs at
219:20 and 219:49. Both callback comparisons are controls only.

The same probe also emits two private directory functions, using
the snapshot-fold jemalloc ABI shim and an unresolved external
STATIC_CONFIG. The fast and slow FDEs at 0x16928b0 and 0x16929b0
each reproduce 211/254 raw bytes and all 254 after placing eleven
fields. Both use the very same object table as the accessor.
Their shared format prefix is 0x44d722 and their suffixes resolve
to 0x4401ce and 0x43dde9. Without the private call boundary the
exported functions also move the return pointer to RAX and measure
257 bytes. The reconstructed private functions agree on both 20-byte
exception tables. CFI matches directly for fast and with four fewer
trailing zeroes on the target for slow. These controls add no text
windows to the [earlier placement](../RE-009-i3910-storage-relocations-wave2/).

## Implementation and comparison

The two clean builds agree on all 22 windows, 794 raw-equal bytes.
83 are property names, 474 rust-alloc, 164 rust-std and 73 vendored RocksDB.
Twelve zero pointer words have separately checked .rela.dyn RELATIVE
addends, leaving 698 comparable bytes outside pointer fields.
The verifier rejects every one-bit data mutation at bit zero, each
truncation and each missing or shifted dynamic entry.

28 previously registered text extents reproduce 18,496/19,559 raw bytes
and 18,451/18,451 outside 277 four-byte fields. Each entry in fields
is [offset, ELF type, addend, base VA]. S + A - P using the earlier
bindings reproduces the complete bodies. This uses known target addresses
and tests consistency with object symbols, child hashes, GOT/imports
and data. It cannot independently predict a link map. Matching copies
are counted as candidates only. In particular 0x1694510 and 0x169a8a0
have identical unplaced bytes. No additional text credit.

For each FDE the object PC32 relocation selects the text section. The
replay follows the CIE back-pointer, checks the range and augmentation,
then compares the CFI instructions. 24 match byte for byte. The target
has four additional zero padding bytes at 0x16957a0, 0x1691e20 and
0x169b590, and four fewer at 0x16914d0. Only this trailing DW_CFA_nop
difference is allowed. Appending a nonzero byte fails. The zR CIE
at 0xca6ed8 matches directly. For zPLR at 0x103d604 the object
DW.ref.rust_eh_personality field at +19 corresponds to the indirect
reference through 0x64efa28 to 0x5cad7b0. The remaining CIE bytes match.
19 LSDA sections, 756 bytes, match at the target FDE references with
no masks. The other nine FDEs have no LSDA. Object and ELF record
addresses, pointer encodings and section layout remain separate.

Main registered 18 of these 22 intervals first (storage relro, literal, dependency and diagnostic shards).
The replay still checks them. The shard holds the other 4 windows, 137 bytes.

## Reproduce

Linux x86-64, Python 3.12.3, rustc and Cargo 1.95.0, ThinLTO, overflow
checks, 16 units for node115-rocksdb-checkpoint. Use cached locked
dependencies. [build.sh](build.sh) requests Rust object generation
with the final linker disabled. The RocksDB and Snappy build scripts
receive the empty output directory as a library search path, avoiding
native compilation. There is no final RocksDB link or executable probe. Neither captured binary runs.

    set -eu
    p=research/work-items/RE-009-i3910-checkpoint-property-data
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    for i in a b; do
        bash "$p/build.sh" work/props151$i
        python3 -B "$p/replay.py" work/props151$i >work/replay151$i.log
        cmp "$p/offline.log" work/replay151$i.log
    done

The storage data shard uses the registration routine adapted from
RE-005-node115-serialization-fork-cgu-data. To regenerate after building,
run python3 -B "$p/replay.py" work/props151a --register and make catalogue.

## Remaining gaps

The native calls, allocation behavior and personality body are outside
the comparison. The property names do not establish persistence of
the returned values. The original build graph, shared symbol ownership
and complete storage denominator remain open. Next compare the core hub unwind record and trace the remaining
formatter table at 0x649daa0.
