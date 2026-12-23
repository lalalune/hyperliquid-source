# RE-009 #3910 · Storage `.rodata` literal inputs reproduced by storage harness builds

Storage lane. Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never executed.

## Result

Twelve complete, relocation-free `.rodata` input sections (367 bytes) read by eight registered `storage`
code windows are raw-equal to the input sections that four existing storage harness builds emit for the
same functions. They are registered as twelve data windows in
`research/data-windows/storage-literals.json`, component `storage`:

- first-party (162 B): the three RocksDB property names `0x1692ff0` (DbHub::checkpoint_evm) passes as `&str`
  (no NUL, so not the `CStr` constants of rocksdb 0.21 `properties.rs`), the serde `expecting` text
  `struct DbAccountInfo` (`0x38dba40`), the field name `blockNumber` (`0x5b57740`), and two 24-byte
  arrays `8, 3, 8` read by the two `RocksDbShard` Debug bodies (`0x44e5d80`, `0x5aa7780`): the name lengths of
  `Exchange`, `Rpc`, `EvmState`.
- upstream text inlined into storage code (205 B, tagged, not first-party credit): `rust-alloc` for
  `a Display implementation returned an error unexpectedly` (two copies, `0x44699c0`, `0x5a007c0`) and
  `no entry found for key`; `rust-core` for the `Result::unwrap()` message; `vendored-crates` for
  rocksdb 0.21 `Could not initialize database.` (`db.rs:665`), all three inside the core open `0x57c6530`.
  The tag is chosen from the text by the `ORIGIN` table in [literals.py](literals.py); without it the
  allocation would follow the untagged consumer.

[offline.log](offline.log) has every count above, one line per section (VA, size, consumer, instruction VA,
instruction bytes, tag, text). [records.json](records.json) adds the build, symbol (hash suffix removed,
because the db-cgu build runs in a temporary directory), unlinked code hash, input section name, field
offset, symbol offset and addend. [compiled.bin](compiled.bin) holds the compiled section bytes in VA order.

## Method

This is the method of [RE-001-node115-rust-literal-rodata](../RE-001-node115-rust-literal-rodata/README.md),
whose `consumers`, `inputs` and `matches` helpers are imported unchanged, applied to storage builds:

1. [build.sh](build.sh) builds, offline with rustc 1.95.0: the db-cgu ThinLTO workspace of
   [RE-009-node115-db-cgu-logic-byte-matches](../RE-009-node115-db-cgu-logic-byte-matches/README.md)
   (its `compile_thinlto_jemalloc`, `-C save-temps`), and the existing builds of
   [account-visitor](../RE-009-i3910-account-visitor/README.md),
   [archive-lookup-writer](../RE-009-i3910-archive-lookup-writer/README.md) and
   [owned-open](../RE-009-i3910-owned-open/README.md) (variant `a`).
2. A compiled function is a consumer when it spans its own section, every relocation field in it is a zero
   four-byte field of type 2, 4, 9, 41 or 42, and its bytes equal a registered node115 `storage` window of
   the same FDE extent outside those fields (windows of other components are skipped).
3. For each PC32 field naming an unmerged `.rodata.*` PROGBITS section (flags exactly ALLOC, at least 8 bytes,
   no relocations), the section start in #115 is the field VA plus the #115 displacement minus symbol
   offset minus addend. The capstone-decoded RIP operand must end at that field and resolve to the same place.
   The whole section must lie in #115 `.rodata`, be aligned, not overlap any other data window, and equal
   the compiled bytes with no mask; the same bytes one byte earlier or later must differ, and flipping the
   first, middle and last bit must be detected by the catalogue comparison.

The first matching build in `BUILDS` order records a section. This names one consumer per section, not
exclusive ownership. Only `.rodata`; no function window, relocation, unwind or gate claim.

## Negative results

- Other storage harness builds tried in scratch (journal-frames, contract-encoder, account-journal,
  home-scan) added no section beyond these twelve; checkpoint-prune `build.sh` does not resolve offline
  (`android-tzdata` missing for chrono 0.4.38). Not part of the replay.
- Of 216 distinct data addresses read by the 127 first-party storage windows, 157 had no data window before
  this packet (a scratch count from the RE-001 FDE decoder; not committed evidence). Most consumers are
  registered from relocation-filled bodies (`placed.bin`) or patched builds, so no compiled consumer here
  equals them outside relocation fields.

## Reproduce

```sh
p=research/work-items/RE-009-i3910-storage-literals
bash $p/build.sh work/lit3910
python3 -B $p/literals.py work/lit3910
python3 -B $p/literals.py --verify
(cd $p && sha256sum -c MANIFEST.sha256)
python3 tools/run_tests.py --only tests/test_storage_literals_3910_115.py
```

`literals.py OUT` replays and checks the committed records and shard without writing; `--register` writes
them and the `research/data-windows.json` evidence digests. `--verify` needs no build: it checks every
section against #115, the instruction bytes and PC32 arithmetic, and the shard rows.
