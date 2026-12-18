# RE-015 node #115 EVM state table readers (Table::get)

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue #3909.
Static analysis only: the node binary is read, never executed.

## Result

Three reader functions, each a complete .eh_frame FDE, are relocation-qualified against a rustc 1.95.0 ThinLTO rebuild
(harness/, linked with --emit-relocs). Every byte outside the linker-emitted .rela.text fields is equal, and every
instruction is equal after masking those fields. Numbers come from records.json; offline.log is the raw run.

| node FDE | bytes | raw equal | relocation fields | reader |
| --- | ---: | ---: | ---: | --- |
| 0x3d48700..0x3d4882d | 301 | 262 | 11 | Table<SlotKey, U256>::get |
| 0x3d48830..0x3d48969 | 313 | 274 | 11 | Table<B256, Bytecode>::get |
| 0x3d48970..0x3d48ae2 | 370 | 330 | 11 | Table<Address, Account>::get |

The readers call the key builders and decoders already registered from RE-015-node115-evm-db-table-helpers
(0x3d47d20/0x3d47ec0/0x3d48020 and 0x3d48180/0x3d484f0/0x3d48330), the shared <[Vec<u8>]>::concat instance 0x3d9e820,
DB::get_pinned 0x3d5e960 and rocksdb_pinnableslice_value/destroy. Those callee operands differ (records.json
'operands', equal false): this harness build's callee bodies are not equal to the node's. Only the reader bodies are claimed.

## Source shape

    pub fn get(&self, k: &K) -> Result<Option<V>, DbError> {
        match self.db.get(self.full_key(k)).map_err(DbError::Rocks)? { None => Ok(None), Some(v) => decode(&v).map(Some) }
    }
    full_key(k) = [self.key(k), Vec::new()].concat()

The node passes the DB's inner rocksdb handle (db+0x40) to get_pinned, that is Db::get with &self promoted to the handle.

## Build devices (not claims about the node's source)

- codegen-units 1 puts the rocksdb get_pinned::<Vec<u8>> instance in the readers' unit, which gives the promoted handle argument.
- key() is inline(never) and address-taken in pin(). Without that, key is inlined, or its &self is promoted to the prefix
  slice (three extra moves per reader). In the node, key is an out-of-line function with several callers.
- cat_a..cat_d give <[Vec<u8>]>::concat extra callers. Without them, [key, Vec::new()].concat() is inlined and folded.
- RocksDB is linked unresolved (bindings only, header from src/node115-db/vendor); the binary is never run.

## Reproduce

    python3 verify.py --build   (cargo +1.95.0, --locked; writes ours.bin, ours.json, records.json)
    python3 verify.py --check   (no compiler; recomputes records.json from the node and ours.*)
