# RE-015: EVM state table key builders and MessagePack decoders in node 115 (relocation-qualified rebuild)

- Issue: 3909. Target: Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Scope: seven complete .eh_frame FDEs. Static analysis only; neither the node nor the harness binary is executed.

| FDE | Size | Raw-equal | Relocation fields | Harness function | Component |
| --- | ---: | ---: | ---: | --- | --- |
| `0x3d47d20` | 411 | 358 | 14 | `Table<SlotKey, U256>::key` (prefix ++ address 20 B ++ slot 32 B big-endian) | evm |
| `0x3d47ec0` | 345 | 288 | 15 | `Table<B256, Code>::key` | evm |
| `0x3d48020` | 347 | 290 | 15 | `Table<Address, Account>::key` | evm |
| `0x3d48180` | 417 | 366 | 15 | `decode::<U256>` | evm |
| `0x3d48330` | 437 | 386 | 15 | `decode::<Account>` | evm |
| `0x3d484f0` | 393 | 341 | 15 | `decode::<revm_bytecode::Bytecode>` | evm |
| `0x57c4710` | 345 | 300 | 15 | same function as `0x3d47ec0` (masked-equal twin) | storage |

[harness/](harness/src/main.rs) is a small crate built with rustc 1.95.0, opt-level 3, ThinLTO, overflow checks, jemalloc,
serde 1.0.230, rmp-serde 1.3.0, base64 0.20.0, rocksdb 0.21.0, alloy-primitives 1.7.3 and revm-bytecode 41.0.0.
A key is `[prefix.clone(), k.to_bytes()].concat()`. A decoder is `rmp_serde::Deserializer::from_read_ref` with
`set_max_depth(32)`, then `V::deserialize`, with errors mapped to `format!("{}: {}", e, base64::encode(bytes))`.
Every byte that differs lies inside a relocation field the linker emitted. [verify.py](verify.py) resolves each masked operand
on both sides ([records.json](records.json)).

The RocksDB C++ library is not built. [harness/rocks-sys](harness/rocks-sys/build.rs) is a bindings-only stand-in that runs
bindgen over the repository's vendored `librocksdb-sys-0.11.0+8.1.1` `c.h`; the link leaves those symbols undefined,
and no compared function calls RocksDB.

## Operands behind the mask

Equal: `<[Vec<u8>]>::concat`, the drop glue of the two-element key array, `raw_vec::handle_error`, `memcpy`,
`base64::encode_engine` and the base64 STANDARD engine (323 B of .rodata), the `"{}: {}"` format template, `format_inner`,
`Display` for `String` and for the rmp_serde error, `drop_in_place<rmp_serde::decode::Error>`, `panic_in_cleanup`,
the 7-entry jump tables and `_Unwind_Resume`.

**Not equal**, all callees of the compared bodies:
- `malloc` and `sdallocx` reach jemalloc on both sides, but the node links another jemalloc build (194 and 165 B against 178 and 152 B).
- The deserialize call in each decoder: U256 2066 against 2065 B, Account 5937 against 5848 B, Bytecode 834 against 1428 B.
  So this packet establishes the decoder bodies only. The `Account` struct (balance, nonce, code_hash) and the use of
  `revm_bytecode::Bytecode` are stand-ins and are not established by these comparisons.
- `drop_in_place<std::io::Error>`: `0x3d57fc0` in the node (209 B, registered under that name) against 173 B in the harness, i.e. another build of the same drop glue.

## Identification

[RE-011-node115-state-read-tags](../RE-011-node115-state-read-tags/README.md) executes the account read `0x3d48970` and the
storage read `0x3d48700`, and [RE-009-node115-whole-storage-proof](../RE-009-node115-whole-storage-proof/verify.py) pairs
each reader with its key builder and decoder: storage read with `0x3d47d20` and `0x3d48180`, account read with `0x3d48020` and `0x3d48330`.
The type names are working names. `0x57c4710` is called from the storage code at `0x57c4870`, so it is credited to storage.

## Not matched (negative result)

The harness also builds the three reads (`Table::get`, node `0x3d48700` 301 B, `0x3d48830` 313 B, `0x3d48970` 370 B), the
scans and `DBCommon::get_pinned` (node `0x3d5e960`, 569 B). They are not registered. The reads come out 3 B longer and
`get_pinned` 576 B. In the node, `get_pinned` takes the RocksDB handle itself, already promoted from `&DB`
(`mov rsi, [r15+0x40]` in the caller), which needs `get_pinned` and the reads in one codegen unit. In the harness the rocksdb
generic lands in another unit. With fewer units it merges, but then the history caller of `key` merges too and `key` is
inlined. A one-unit build gives the promoted `get_pinned` with the node's prologue but a different tail block order.

Seven newly registered windows, 2,695 B in total (2,350 B evm, 345 B storage). No acceptance gate changes.

## Replay

```sh
python3 research/work-items/RE-015-node115-evm-db-table-helpers/verify.py --check
python3 research/work-items/RE-015-node115-evm-db-table-helpers/verify.py --build
python3 -m unittest tests.test_evm_db_table_helpers_115
```
