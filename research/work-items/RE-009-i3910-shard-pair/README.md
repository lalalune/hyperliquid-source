# RE-009 · #3910 · Substring predicates in the shard guards

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. Both windows already belong to
Storage as **rust-core dependencies**.

| Predicate | Caller | Raw | Wave 4 | Placed | FDE | Raw → placed |
|---|---|---:|---:|---:|---|---:|
| 0x43cd5b0 | 0x44699c0 | 2,343 | 2,387 | 2,437 | 0xea704c | 73 → 80 |
| 0x59dbff0 | 0x5a007c0 | 2,362 | 2,395 | 2,437 | 0xfbd6bc | 73 → 80 |
| Total | | 4,705 | 4,782 | 4,874 | | 146 → 160 |

The predicates match at all 4,874 bytes. This removes the 28 masks left
by [Wave 4](../RE-009-i3910-storage-relocations-wave4/) and adds 92 equal
bytes. Both complete 80-byte exception frames agree. The [overlap
audit](overlap.log) found no prior coverage of either frame. All ten
referenced panic Location records are already covered and excluded.
No new function or component gate is claimed.

## Meaning for Storage

The [earlier guard reconstruction](../RE-009-node115-db-shard-guards/)
renders a home path and checks for the shard name as a case-sensitive
substring. The EVM guard calls the first predicate at 0x4469aa9. The
core guard calls the second at 0x5a00902 and 0x5a00988. In order these
are the EvmState, Exchange and Rpc checks. The same grouping and search
appear in [OwnedHome::check](../../../src/node115-db/rocksdb-checkpoint/owned.rs)
and [RocksDbShard::dir_name](../../../src/node115-db/src/rocks_db.rs).
A name embedded within a longer directory component can therefore trigger
the guard. Both windows implement Rust's `<&str as Pattern>::is_contained_in`.
Other callers can use the same runtime code. The comparison leaves the
caller's panic behavior, non-UTF-8 handling, database I/O and whole-ELF
layout outside its scope.

## How the bindings are selected

[Probe](probe.rs) calls the standard library directly. Rust 1.95.0,
optimized ThinLTO and overflow checks produce the same complete STT_FUNC
in two fresh directories. [Extraction](extract.py) reads the matching
post-ThinLTO object, all 25 RELA entries, the 241-byte SIMD closure,
the five Location sections and their path relocations, the CIE and FDE.
[Compiler records](compiler.json) preserve the raw sections and actual
symbol names. The initial object glob included more than one codegen
unit. Selecting the object with the predicate's text section fixed it.

[Replay](replay.py) verifies the input digest. It erases both predicates
and both FDEs together before prediction, once with 0xcc and once with
zero. The read method also rejects overlap. The earlier partial payload
enters only in the scoring step. These are retrospective tests. Original
operands were public before the experiment. The following layout
inferences use independently readable sections of the same binary.

* Eleven GOTPCREL fields per copy use the dynamic bcmp slot or a unique
  RELATIVE slot for StrSearcher::new, slice_error_fail or panic_bounds_check.
  [Witnesses](witnesses.json) pin independent registry IDs, labels, complete
  FDE extents and body digests from 2dcdda41af4ee4f4c55ef76c163a98081b025f36.
  The two guard functions supply three instruction-boundary calls.
* Eight PC32 references per copy name five exact
  `library/core/src/str/pattern.rs` records. Their file pointer addends,
  path, lengths, lines and columns come from the compiled data. The
  line 1129 candidate at 0x6488020 lies between the 0x43cd290+0x2de and
  0x43cea10+0x14 LEA fields. Its counterpart at 0x64b6fb0 lies between
  0x59db990+0x220 and 0x59dcd70+0x19. The four consecutive bounds-check
  records follow the alloc::string Location referenced by 0x43ce420+0x4fc
  or precede the table referenced by 0x5a007c0+0x216 and +0x240. The
  object supplies both their order and the use of each label. Table
  pointer addends on the far sides of both pools corroborate the copies.
* Six PLT32 calls per copy use one SIMD closure. Eleven indexed functions
  agree with all 241 bytes of the compiled closure. Scanning the redacted
  text for direct E8/E9 and RIP-relative LEA operands and checking dynamic
  RELATIVE addends leaves two closures and ten of 82 candidate Locations
  without a surviving reference of those forms. This scan cannot exclude
  arbitrary indirect references. Each remaining closure immediately
  follows an aligned 497-byte split routine. Its +0x1db LEA selects a
  pattern.rs line 521 record. That record directly precedes line 1129
  in the core group, with one intervening line 461 record in the EVM
  group. This links the independent anchors to 0x44e58d0 and 0x5a5d260.
* Each signed four-byte instruction operand is S − 4 − P. The frame
  positions come from the separate `.eh_frame_hdr` index. Both outside
  neighbors agree on CIE 0xca6ed8 and bound the full record. Only the
  CIE distance and code PC are placed. The unaltered compiler length,
  augmentation and CFI bytes agree. The `zR` CIE has no LSDA.

[Records](records.json) give all displacements, disjoint instructions,
candidate references and comparisons. Offsets into [placed.bin](placed.bin)
are 0 and 2,437. Offsets into [data.bin](data.bin) are 0 and 80. No
normalization mask remains.

## Reproduce

Use Linux x86-64, rustc 1.95.0 (59807616e), Python 3, pyelftools 0.33
and Capstone 5.0.7. Run from repository root. No Cargo dependencies,
network, or captured execution are needed.

```sh
p=research/work-items/RE-009-i3910-shard-pair
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/rebuild.sh" work/shard-pair-rebuild
python3 -B "$p/replay.py" >work/shard-pair-check.log
cmp work/shard-pair-check.log "$p/offline.log"
python3 -B "$p/overlap.py" b1d4f373ffd42dbc670bd622fe5e267de396600f
```

[Build log](build.log) records the matching compiler outputs and two
synthetic Rust tests for case, group, substring, empty-string, Unicode
and vector-width boundaries. Only the synthetic test binary was run.
[Offline results](offline.log) cover both erasures, every single-byte
change, shifts and truncations, both one-byte displacement shifts for
each field, 126 cross-copy symbol substitutions, all 20 alternative
SIMD choices, a missing GOT slot and a corrupted disjoint LEA. For
a post-integration audit, omit the revision from the overlap command.
