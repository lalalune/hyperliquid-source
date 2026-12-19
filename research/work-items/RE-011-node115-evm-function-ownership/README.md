# RE-011: which uncompared node 115 functions belong to evm

- Component: `evm`, issue 3918.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for extents and anchors, inference for owners. No gate or window changes.

## Question

128 uncompared functions were allocated to evm because they lie next to an evm function. Which are evm code, and
which evm functions did that list miss? The identity gate needs the answer for `total_function_windows`.

## Result

[verdicts.tsv](verdicts.tsv) lists 271 uncompared functions: the 128 leads, the core functions and CoreWriter
decoders named in the issue, every function found by the census below, and the seven callers and copies added under
"Second pass".

| Owner | Claim | Functions | Bytes |
| --- | --- | ---: | ---: |
| evm | intrinsic | 159 | 540,616 |
| evm | inferred | 44 | 88,441 |
| dependency | intrinsic | 8 | 9,479 |
| dependency | inferred | 14 | 28,445 |
| other component | intrinsic | 21 | 31,720 |
| other component | inferred | 12 | 15,197 |
| open | | 13 | 9,257 |

- With the 441 registered first-party evm windows (722,347 bytes on 2026-12-17, fourth pass), evm has at least 563 functions:
  122 listed evm functions are not registered yet. `total_function_windows` stays null: 13 functions are open, and a function without an anchor is not found.
- The largest part is decoders. The node has a first-party wire form for blocks and transactions
  (`SealedBlockWire`, `TxEip7702Wire` and eight more), each with up to eight reader functions.
- Adjacency is a poor guide here: `Trigger`, `PerpDex`, `UniqueKeyState`, `PerpMeta` and staking-link functions
  were on the evm list.

## How a verdict is supported

[audit.py](audit.py) reads the ELF, disassembles every function and checks each anchor in the table:

| Anchor | Meaning |
| --- | --- |
| `ty:` | the function uses a string record with exactly this text |
| `str:` | the function points at text starting with this; the used length is not checked |
| `loc:` | the function uses a panic Location in this source file |
| `slot:`, `got:` | this data slot holds the function; `got:slot@user` also names a function that reads the slot |
| `caller:`, `sole:` | a direct caller; `sole` means the only one, with no pointer to the function in data |
| `callee:`, `gotcallee:` | a function it calls directly, or whose GOT slot it reads |

*Intrinsic* means the function itself names an evm type, field, source file or table slot. *Inferred* means the owner
follows from callers or callees only. Names in the notes are descriptions, not recovered symbols.

The census lists every function that names one of 23 evm types or a file in `l1/src/evm/`. All 158 are in the table or
already registered.

## Reproduce

```sh
python3 research/work-items/RE-011-node115-evm-function-ownership/audit.py --registry
python3 -m unittest tests.test_evm_function_ownership_115
```

Needs Capstone 5. Output is in [offline.log](offline.log). Controls: a dropped row is reported by the census, and a
wrong type, a wrong table slot, a short extent, a wrong status and a shared callee are rejected.

## Second pass

- `0x547e630` runs revm with first-party strings (`transaction id overflow`, `utils::abi_decode`) and drops
  `Vec<AlloyLog>`. Its only callers `0x5480200` and `0x5480650` are reached only from `0x55ffc90` and `0x5600b00`,
  which the block builders and the global vote execution call. All five are evm, inferred.
- `0x2a1dd50` handles action arm 8 (`evm_raw_tx`), with copies `0x4fb7b60` and `0x4fb8990`. Its callees `0x22def80`
  (`unexpected tx type`, sole caller), the copy `0x5ae6250` and `0x4210fa0` are evm, inferred.

## Third pass (2026-12-17, evm-lead)

- Four open sequence visitors are placed. `0x184d5c0` and `0x2fd3df0` are registered by exchange as `AbstractionCounters`
  visitors. Their decoders `0x1921060` and `0x333eef0` have a third copy, `0x4b813b0`: all three are 9,195 bytes and their
  1,900 instructions agree outside rip-relative and branch operands. `0x4824bc0`, whose only direct caller is `0x4b813b0`,
  is therefore exchange, inferred, although it is 1,094 bytes instead of 1,438. `0x389a4c0` is called only by a serde
  `ContentDeserializer` instance: dependency, inferred.
- Rows where this table and the registry disagree, left as they are: the 15 CoreWriter decoders `0x38d3880..0x38d7f11`
  are registered under l1-shared as `utils::abi_decode` instances (`RE-010-node115-l1-shared-abi-decode`), and the
  `EvmArchiveBlock` reader `0x1968f20` under storage, whose caller `0x26985d0` is storage too. Both are owner policy
  for generic or archive code, not a wrong type.
- Fourteen windows whose owner contradicted this table moved in `RE-001-node115-function-owners/moved-windows.tsv`.

## Fourth pass (2026-12-17, evm-lead)

- Three open rows are placed by the users of their GOT slots; none of them is evm. `0x44da740` (64 bytes) packs
  `(&u64, &u8, &f64)` for `0x3d97650`; slot `0x64e7ad0` is read only by the assets functions `0x2c22790`, `0x55556a0`
  and `0x55581e0` (books.rs, spot_meta.rs). `0x4493270` (decimal text) is reached only through slot `0x64e6bf0` from the
  dex-registry functions `0x28cd7a0`, `0x538cd30` and `0x5397b50`; it may be a shared quantity formatter (#3908).
  `0x44daf80` is reached only through slot `0x64e7b68` from the `send_to_evm_with_data` handler `0x2c33880` and its
  copies `0x55774c0` and `0x5577ed0`, all action-dispatch. All three are other, inferred.
- `0x1768fe0` (in-place collect) and `0x1768aa0` (its `InPlaceDstDataSrcBufDrop` cleanup) were registered as first-party
  evm windows by `RE-011-node115-evm-signed-list-1768fe0`. Both are `alloc` library code instantiated with the wire
  types, as this table already said, so they moved to foundation with the `rust-alloc` dependency tag
  (`RE-001-node115-function-owners/moved-windows.tsv`). Their bytes and evidence are unchanged.
- Still open, with what is known: `0x433bcf0` is read through slot `0x64e6d98` by the opcode handlers `0x4326080`,
  `0x4330ea0`, `0x4f00c30`, `0x4f04140` and by `0x2977cd0`, `0x2993bd0`; it hashes a key (`hash_one`) and calls the
  database through a vtable, so it is probably a revm journal or cache load instantiated for the node database.
  `0x43c8b20` references the decimal digit table `0x46ea12`; its users are four revm
  interpreter instances. `0x43c89a0` has one info-api and one evm user.

## Fifth pass (2026-12-19, evm-lead)

- The EVM state LtHash helpers move from abci to evm. Nine windows registered by the RE-009 #3923 LtHash packets
  (`0x3c27a20` remove_slot, `0x3c27ba0` remove_account, `0x3c27d10` remove_batch, `0x3c287d0` storage update,
  `0x3c28a90` bytecode replacement, `0x3c28d80` account replacement, and the stores `0x3d48af0`, `0x3d49270`,
  `0x3d49a60`; 9,335 bytes) operate on EVM state. Observed: their direct callers are only `0x38c2a40`, `0x38c3240`
  and `0x434d2c0`; each store has one caller, the replacement or update above it; four of them call the registered evm
  table readers `Table<SlotKey, U256>::get` (`0x3d48700`), `Table<Address, Account>::get` (`0x3d48970`) or
  `Table<B256, Bytecode>::get` (`0x3d48830`). Their own packets say that no first-party Location proves a crate and that
  the abci allocation followed an inventory. Inferred: they are EVM state-hash code (`l1/src/evm/hash.rs` is the only
  first-party hash file that pairs with them; `0x38c2580`, hash.rs:68, writes the three EVM hash records). The `LtHash`
  type itself, its MessagePack writer `0x36c5b50` and its serde visitors stay with abci: many abci state readers use them.
  Bytes, labels apart from the leading component word, and evidence are unchanged. Moves are in
  `RE-001-node115-function-owners/moved-windows.tsv` with the old labels. The RE-009 check scripts still describe the
  windows as abci; rerunning them in check mode reports registry drift for these nine, as for earlier moves.
- `0x38c2a40` (open) is evm, inferred: it is reached only through GOT slot `0x64e9530` from `0x38c3240`, and it calls
  the account and bytecode LtHash replacements. For each changed account it reads the stored account (rocksdb
  `get_pinned` `0x3d5e960`) and compares the code hash with the empty-code hash before replacing entries.
- Two unlisted callers are added as evm, inferred: `0x38c3240` (2,129 bytes), reached only through GOT slot
  `0x64e9538` from `0x433e7a0`, the revm transaction loop that the block builders `0x29a6b90`, `0x5601e50` and
  `0x5605ee0` call; and `0x434d2c0` (1,648 bytes), whose sole caller is the system-contract function `0x434bda0`.
  Both drive the LtHash operations above. The owners table had `0x38c3240` as a storage lead.
- Unknown: whether `0x422f030` (storage, "Write checkpoint LtHashes by extension", sole caller `0x38c2580`) is storage
  or evm code. It stays with storage (#3910).
- Four more open rows are placed. `0x433bcf0` (2,265 bytes) is evm, inferred: it is reached only through GOT slot
  `0x64e6d98` from the opcode handlers `0x4326080`, `0x4330ea0`, `0x4f00c30`, `0x4f04140` and from `0x2977cd0`,
  `0x2993bd0`; it hashes the key into an in-memory cache and on a miss calls `Table<Address, Account>::get` and
  `Table<SlotKey, U256>::get`, so it is the node database's storage load. `0x43c89a0` (375 bytes) is evm, inferred:
  reached only through GOT slot `0x64e7060` (users `0x2a39b80`, `0x5441fe0`), it calls the same two table readers
  (`EvmDb::storage_ref`, from the evm-p01 analysis). `0x1834fa0` and `0x480d3a0` are the IpOverrides sequence
  visitors that `RE-012-node115-ip-overrides-bytes-seq` registered under node-runtime; other, inferred.
- `0x43c8b20` (920 bytes) and `0x518d140` (305 bytes) are evm, inferred, and belong to one database wrapper. Observed:
  `0x43c8b20` is reached only through GOT slot `0x64e6450` (users `0x29951e0`, `0x2995350`, `0x43319a0`,
  `0x4f04fc0`); it searches an L1Map at `self+0x1b20` (BTreeMap search `0x35bf5a0` or VecDeque binary search
  `0x4559810`), and on a miss writes the block number in decimal (digit table `0x46ea12`) and hashes it with Keccak
  (`0x633a380`, `0x633a460`). `0x518d140` clones a 0x1b40-byte value: an EvmDb through `0x3915d30` (evm) and an L1Map
  at `+0x1b20`. Inferred: the wrapper is EvmDb plus a block-hash map, and `0x43c8b20` is its `block_hash`, with
  revm's `keccak256(number.to_string())` fallback. The wrapper's type name is not in the binary.
- `0x42106a0` (345 bytes) is evm, inferred: its sole caller is the pool retain `0x3d98660` below the mempool insert
  `0x4212270`, and the #3929 denominators work has since registered it as the EVM pool one-day expiry predicate.
- `0x433e7a0` (22,684 bytes, added) is revm-handler code, intrinsic: it carries revm-handler pre_execution, post_execution and
  frame Locations and revm-interpreter Locations, is reached only through GOT slot `0x64e6e38`, read by the block builders `0x29a6b90`, `0x5601e50`, `0x5605ee0`
  and `0x4344040`, and commits through `0x38c3240` (GOT). It is the revm execute-and-commit path instantiated for the
  node database: a dependency, not first-party evm credit, although its database calls lead into evm code.
- 5 rows (3,426 bytes) are still open, all serde helpers whose type is not named.

## Limits

- A type name shows what a decoder builds, not which crate it was compiled in.
- Serializers carry field names only. Those rows rest on field text such as `read_precompile_calls`.
- The `--registry` lines change as windows land. The anchors do not.

## Next

Place the 5 open functions.
