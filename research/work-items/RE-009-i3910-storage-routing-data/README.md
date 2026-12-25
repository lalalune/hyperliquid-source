# RE-009 #3910 · How do the two DbKind routes and the checkpoint formatter bind their data?

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source baseline 2af0f49cbd. All addresses are ELF virtual addresses.
Static comparison only. No acceptance gate requested.

## Evidence

The [shard guards](../RE-009-node115-db-shard-guards/) already compare
the text and check individual operands. This replay follows their emitted
object references into the actual input data sections and compares each
table and literal run. [windows.json](windows.json) retains the unplaced
PC32 cells, destinations, placed bytes, dynamic addends and eleven text
controls with their raw bytes and exact masks. [data.bin](data.bin)
contains the resulting Rust data slices in record order.

| Consumers | Prefix pointers / bytes | Debug formatter | Local names / lengths / offsets |
| --- | --- | --- | --- |
| 0x3d4c7c0, 0x3d4cbe0, 0x3d4d000 | 0x6479df0 / 0x7bd4ed | 0x3d5ca00 | 0x7bd5b5 / 0x7bd860 / 0x7bd948 |
| 0x57c58d0, 0x57c5cf0, 0x57c6110 | 0x64b1038 / 0x936108 | 0x57e9350 | 0x936340 / 0x9366a8 / 0x936790 |

Each router has a 1,056-byte FDE. At +0xd9 it loads the prefix table
address, then indexes by eight and requests two bytes. At +0x213 it
selects the formatter. Each 44-byte Debug FDE references 29 u64 lengths
and 29 i32 displacements through fields at +6 and +17. Each copy has
a separate contiguous 58-byte prefix run and 379-byte local name run.
Three 16-byte names resolve to shared addresses, PortfolioSamples
at 0x4513c0, SettledQuestions at 0x452820 and EvmStateAccounts at
0x456bf0. Those addresses count once. The other 26 names occur in
discriminant order within each local run.

The 403-byte checkpoint marker FDE at 0x1696b90 has five relevant references.

* +71, 0x6408be8, the 48-byte String fmt::Write table. Drop, write_str,
  write_char and write_fmt bind 0x1696d90, 0x1696aa0, 0x1696990 and
  0x1696d70. The last method references the same table at +9.
* +90 and +101, 0x6408c50 and 0x47b450, the pointers and lengths
  for Exchange, Rpc and EvmState, in that order.
* +296, 0x6408c30, the 32-byte fmt::Error Debug table. Its only
  method is 0x1696970. The word at +0 is zero without a relocation.
* +303, 0x6408c18, a 24-byte Location pointing at 0x4313e9. The full
  compiler path, length 75, line 2916 and column 14 match.

The checkpoint writer FDE 0x1692ca0..0x1692fe9 also references
0x6408a10 at 0x1692ee0 and 0x1692f0c. Both calls pass the 43-byte
unwrap diagnostic and use the same unwrap_failed GOT slot 0x64df6a0.
Their Location records identify db/src/db_hub.rs at 62:41 and 68:14.
The 32-byte table matches the Rust Debug vtable for anyhow::Error.
Its drop at 0x1693220 is eight bytes raw-equal, ending in an indirect
jump through the error object's first slot. Debug at 0x1457040 has
one GOTPCREL jump through 0x64dfc18 to 0x14566a0. The two calls support
the type attribution. The indirect drop destination is instance-dependent.

## Implementation and comparison

The pinned guards build uses src/node115-db/src/db_hub.rs and rocks_db.rs.
[prefix.rs](prefix.rs) evaluates DbKind::prefix_bytes through both a match
and an array over ALL in the same build. The direct match emits a relative
switch. The indexed array emits 29 absolute references with identical leaf
order. The latter models the observed table layout. It does not identify
the original source expression. The three arrays containing only pointers
have no comparable non-relocation bytes under byte_progress.compare_data.
All 61 R_X86_64_64 fields, their target RELATIVE slots and string contents
are checked separately and excluded from the data totals.

Both Debug tables use compiler-emitted PC32 with addend equal to the
cell offset. For each, place S + A - P using the observed literal run
base, cumulative Rust lengths and three shared addresses above. Every
string must compare before accepting this placement. Neither unplaced
zero table matches. The resulting tables cannot be interchanged.
The addresses are input placement hypotheses, so this tests references
and contents without recovering linker layout independently.

Two clean builds agree on 16/16 data windows, **1,778 bytes** equal
after PC32 placement. 1,642 bytes are storage and 136 are dependencies
(rust-alloc, rust-core and anyhow). Eight zero-filled eight-byte dynamic fields in the latter
are checked against .rela.dyn, leaving 1,714 non-relocation bytes.
Eleven already compared FDEs reproduce 1,776/2,024 raw bytes and 1,764/1,764
outside 65 four-byte object relocations. No text credit. See
[offline.log](offline.log) for all byte flips, truncations, table
swaps, missing and shifted slot controls.

Main registered 3 of these 16 intervals first (storage relro, literal and diagnostic shards).
The replay still checks them. The shard holds the other 13 windows, 1,674 bytes.

## Reproduce

Linux x86-64, Python 3.12.3, cargo and rustc 1.95.0 (59807616e),
LLVM 22.1.2. Run from the repository root with the locked dependencies
cached. The build uses the guards Cargo.lock, release ThinLTO, overflow
checks and saved object files. The second probe [unwrap.rs](unwrap.rs)
uses the vendored anyhow 1.0.86 source directly with std and std_backtrace
(the stable build.rs selection), the MIT snapshot-fold allocator shim, two ThinLTO units
and a disabled linker.
Neither Rust executable nor node runs.

    set -eu
    p=research/work-items/RE-009-i3910-storage-routing-data
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    for i in g h; do
        bash "$p/build.sh" work/route150$i
        python3 -B "$p/replay.py" work/route150$i >work/route150$i.log
        cmp "$p/offline.log" work/route150$i.log
    done

To regenerate the storage shard, use the packet registration routine
adapted from RE-005-node115-serialization-fork-cgu-data, then the catalogue.

    python3 -B "$p/replay.py" work/route150g --register
    make catalogue

## Remaining questions

The two placements are separate local comparisons. This leaves the
integrated link, codegen-unit assignment, other vtables, unwind identity
and complete storage denominator open. The deeper anyhow ErrorImpl::debug at
0x14566a0 is 1,073 bytes. Using the default allocator yielded 1,045,
or 517 with std_backtrace omitted. The allocator shim restored the
four sized deallocations through 0x64df4a0 and reproduced 944/1,073
raw bytes, 933/933 outside 35 relocation fields. To repeat the control,
omit the allocator declaration and jem_shim extern in a scratch copy.
Next resolve the remaining formatter references, particularly indirect
error and backtrace dispatch, against the earlier RE-002 placement.
