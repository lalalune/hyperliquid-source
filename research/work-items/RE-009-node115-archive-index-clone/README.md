# Node #115: storage `ArchiveIndex` clone (0x232ae70) matched from Rust source

`<ArchiveIndex as Clone>::clone` is the `#[derive(Clone)]` of the archive index in
`src/node115-db/archive-block/index.rs`: three `Table` values (`prefix: Vec<u8>`,
`db: Arc<OwnedDatabase>`, `kind: DbKind`, 40 B each, using the file's manual `Clone for Table`).
The probe is a copy of `RE-009-node115-archive-index` (same `probe.rs`, the same `index.rs` through
`#[path]`, same crate versions and release profile, one codegen unit for the bin crate). One change in
`projection.rs`: after the reader projection it calls `<ArchiveIndex as Clone>::clone` through a
`black_box`ed function pointer, so the clone stays out of line. In #115 its caller 0x2a06530 also reaches
it as a separate function.

Built with rustc 1.95.0 over the bindings-only `librocksdb-sys` stand-in of
`RE-009-node115-db-table-delete`, copied to `rocks-sys/` with the feature names `rocksdb` 0.21.0
asks for added, which carry no code. The result is linked with unresolved RocksDB symbols and is never
run. The clone is 507 B like #115 0x232ae70-0x232b06b and equal to it outside its 13 relocation fields
(455 raw-equal bytes). `match.py` binds all 13: three jemalloc `malloc` GOT loads (0x6355830), three
`memcpy` GOT entries, three `alloc::raw_vec::handle_error` loads (0x141e264), two calls to
`drop_in_place<Table>` (0x22fc9b0, registered as node115-rust-core-storage-index-22fc9b0),
`_Unwind_Resume` and `panic_in_cleanup` (0x1680cab). `rebuilt.bin` holds the body as compiled. No
field is filled from the target.

## Observations

- 0x232ae70 has the same instruction sequence as the registered readers projection 0x232e7d0
  (`node115-fp-storage-index-232e7d0`). Only the field offsets differ: the tables sit at 0/0x28/0x50
  of the source instead of 0x20/0x118/0x210 of the route block. The longer 0x232e7d0 (537 B) comes from
  disp32 operands.
- `controls.py`: the same build's clone does not match 0x232e7d0. The same build's
  `projection::readers` matches 0x232e7d0, which shows this build setup reproduces that sibling; it is
  already registered and is not credited again here.

## Limits

- Owner: the type and its derive are storage code (archive-block). The caller 0x2a06530 is EVM RPC code
  that clones the index out of a request extension. That caller is not part of this packet.
- The function-pointer call in `projection.rs` is a probe device. The real caller is not rebuilt.

## Reproduce

    ./build.sh OUT                 # prints OUT/release/deps
    python3 match.py --object OUT/release/deps
    python3 match.py --verify      # no build needed
    python3 controls.py OUT/release/deps

`offline.log` is the recorded output of these commands.
