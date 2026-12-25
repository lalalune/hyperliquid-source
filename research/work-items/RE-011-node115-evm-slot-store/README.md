# RE-011: store one row in the EVM storage slot table (0x3d49270)

- Component: evm; dependencies: none. Issues: #3918 (evm), #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `38248be697`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (2,021 bytes, 1,873 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3d49270` | 2,021 | main-u16 | `store one storage slot row in an EVM state table (0x3d49270)` |

Builds: `main-u16` is `harness/Cargo.toml`, 16 units.

`0x3d49270` (2,021 bytes) writes one storage slot of the EVM state. It is the third instance of the table store whose account and code
instances (`0x3d49a60`, `0x3d48af0`) were matched in [RE-011-node115-evm-table-store](../RE-011-node115-evm-table-store/README.md); that packet left
this one open. The packet replaces the unequal row of `RE-009-i3923-abci-lthash-stores`.

Observed in the node:

- The row is 64 bytes: the word at +0 (four limbs), the 20-byte address at +32 and the reference to the value at +56. Without a value an empty
  write batch is committed.
- With a value and a tracked table (tag 1 at +0) the tracker map is searched (`0x35bfa90`, address first, then the word) and the progress is loaded on a
  miss (`0x3704210`). An 8-byte allocation holds the reference to the value until after the batch insert.
- The database key is `prefix ++ address ++ word in big-endian order` in one 52-byte allocation, joined with the prefix (+0x28, +0x30) and
  then with an empty vector through `0x3d9e820`.
- The recorder (+0x48) gets the row through `0x452a5c0`, the value is serialized by `0x43c43a0`, named fields for modes 23, 26, 27 and 28. A failed
  serialization stores an empty value. The mode byte (+0x40) then decides how the progress continues, as in the other two instances.
- The write goes through `0x3d5eba0` with the handle at +0x40 of the owner; its error is dropped.

What closed the difference (inferred from the build):

- In this harness the one row is written in a loop over the one-element vector, with the key borrowed; without the loop this harness gives another
  body. The loop is one sufficient form, not evidence for the original source. The loop-free source of
  [RE-011-i3918-evm-slot-store-3d49270](../RE-011-i3918-evm-slot-store-3d49270/README.md) gives the same code, and with `std::time::Instant::now()` in
  place of its clock stand-in the same exception table; with 20-byte and 32-byte keys added, that source also gives the account and the code store.
- The node loads the limbs in the order 3, 2, 0, 1 before it allocates the prefix copy, and swaps them in the order 0, 1, 2, 3 after the 52-byte
  allocation.
- The word is converted before the key vector is allocated.
- `ruint` 1.20.0 supplies the comparison and the big-endian conversion.

Build devices: the account and code instances, `keep`, `cat` and `drops` are extra users that keep the shared helpers out of line; `COUNTED` is a constant
condition of which the node holds no trace; the allocator shim leaves the `_rjem_*` symbols undefined. The unit count (16) is not critical: 6 to 16
give the same body. Names, types and module placement are inferred. In this form the account and code
instances are five bytes longer than the node (1,930 and 1,921 bytes, one instruction more): the node jumps from one landing pad into the next and
shares its call of `0x3d54580`, this harness has a second copy of that call. So the source is not claimed to be the original spelling.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 18 referenced symbols: 6 not compiled by this harness; 5 different body; 5 equal body; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::collections::btree::map::entry::Entry<evm_slot_store::slot::Slot, evm_slot_store::` | `0x3704210` | Row tracker entry initialiser, storage slot key (RE-009-node115-agy-storage-relocation-fields) | different body: 429 bytes built, 1635 in the node |
| `core::ptr::drop_in_place::<std::io::error::Error>` | `0x3d57fc0` | core (rustc-1.95.0-sysroot) _ZN4core3ptr42drop_in_place$LT$std..io..error..Error (RE-002-node115-wave20-alloc-drop-link) | different body: 173 bytes built, 209 in the node |
| `evm_slot_store::rocks::write` | `0x3d5eba0` | rocksdb 0.21.0 DBCommon::write (RE-009-i3910-account-batch) | different body: 6 bytes built, 365 in the node |
| `<evm_slot_store::Word as evm_slot_store::Data>::ser` | `0x43c43a0` | ruint (1.21.1) _ZN5ruint7support5serde81_$LT$impl$u20$serde_core..ser..Serialize (RE-002-node115-ruint-msgpack-link) | different body: 6 bytes built, 283 in the node |
| `<evm_slot_store::slot::Slot as evm_slot_store::Key>::record` | `0x452a5c0` | Rolling record writer, one per record type (RE-001-node115-alt-line-writer-placements) | different body: 6 bytes built, 477 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-node115-evm-slot-store/harness/Cargo.toml
python3 -B research/work-items/RE-011-node115-evm-slot-store/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
