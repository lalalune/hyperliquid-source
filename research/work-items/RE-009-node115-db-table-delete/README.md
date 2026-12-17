# Node #115: storage table delete (0x3d4c6a0) matched from Rust source

`src/main.rs` deletes one key from a RocksDB table through a single write batch:

```rust
let mut b = rocksdb::WriteBatch::default();
b.delete(self.data.full_key(k));
if !b.is_empty() {
    if let Err(e) = self.data.db.rocks.write(b) {
        let _msg: String = e.into_string();
    }
}
```

Built with rustc 1.95.0 (ThinLTO, 256 codegen units, overflow checks, tikv-jemallocator 0.6.0, rocksdb
0.21.0 over a bindings-only librocksdb-sys stand-in copied from `RE-015-node115-evm-db-table-helpers`),
`Tables::<SlotKey>::delete` is 282 B like #115 0x3d4c6a0-0x3d4c7ba and equal to it outside the 15
relocation fields. `match.py` binds 8 of them: the slot key builder at 0x3d47d20, the two-part `concat`
at 0x3d9e820, the `Vec<u8>` pair drop at 0x3d54580, the jemalloc free slot and `_Unwind_Resume`. The 7
unbound fields are the RocksDB C entry points (`rocksdb_writebatch_create/delete/count/destroy` GOT
slots) and `DBCommon::write` at 0x3d5eba0, which have no registered window yet. `rebuilt.bin` holds
the objects as compiled; no field is filled from the target.

The 0x3d4c310 sibling (301 B, same body for an `Address` key) is not matched: #115 copies the 20-byte
key to the stack before calling the key builder at 0x3d48020, and none of the spellings tried
(by value, `&mut`, `Address::from`, `from_slice`) keep that copy (10 diff lines, notes only).

## Limits

- `Tables`, `Table`, `Db` and the field names are chosen here. The bytes show the table at offset 0x20
  of `self`, a `Box`ed RocksDB handle at offset 0x40 of the shared database value (two `String`s
  before it fit that layout), and an error that is turned into its `String` and dropped.
- `controls.py`: discarding the result through a `let _` binding (287 B), a database value without
  the two leading fields (282 B, different handle offset) and a probe without other callers of the
  key builders (681 B, builder inlined) do not match.

## Reproduce

    ./build.sh OUT                 # prints OUT/release/deps
    python3 match.py --object OUT/release/deps
    python3 match.py --verify      # no build needed
    python3 controls.py SCRATCH

`offline.log` is the recorded output of these commands.
