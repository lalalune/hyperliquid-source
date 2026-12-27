# RE-011 cached storage read of the EVM account cache, 0x5441fe0

Component `evm`, issue #3918, code of the crate revm-database. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which source compiles to 0x5441fe0..0x54423ba (986 bytes)?

Result: `<CacheDB<&Store> as Database>::storage` of revm-database 41.0.0, where `Store` is the account database of the
node. No byte differs outside relocation fields.

## What the function does

It reads one storage slot through the cache. A cached account answers from its slot table; a missing slot is read from
the database unless the account state says that the storage is cleared or the account does not exist, and is then kept.
A missing account is read first (0x43c8f80). If it exists, the slot is read (0x43c89a0) and the account is cached with
that slot. If not, an account without storage is cached and the slot is zero.

## What decides the bytes

* One codegen unit for the crate that instantiates the cache, with other users of the two table lookups and of the slot
  insert, so that these stay functions. With three or more units the compiler cannot see that the lookups do not keep
  their key and copies the address and the slot number first (1,076 or 1,078 bytes).
* The database reads are separate functions in another crate and return values without an error
  (`Error = Infallible`): the function has no path for a database error.

## Operands

[records.json](records.json) lists every field with the destination read from #115 and what the rebuild has there.
[bodies.bin](bodies.bin) has empty fields. [placed.bin](placed.bin) has these destinations in the fields and is the
registered body.

The unit count that gives this function changes its callees, so most callee bodies differ in that build. A second build of
the same harness with three units gives three of them without a difference outside relocation fields:
0x4ef7a20 (`rustc_entry` of the slot table, 345 bytes), 0x4ef8600 (`insert` of the slot table, 603 bytes) and 0x5638ef0
(drop of the cached account, 119 bytes). They were registered before and get no new row here. Not equal in either build:

* 0x4ef7ce0, `rustc_entry` of the account table: 343 or 354 bytes against 360. Same table and entry layout.
* 0x5be5980, `DbAccount::from(AccountInfo)`: 677 against 658. 0x5be5c20, `DbAccount::new_not_existing`: 377 against 365.
  Both names come from the earlier match RE dw4 of these addresses.
* 0x43c8f80 and 0x43c89a0, the account and slot reads of the node database, are stand-ins with the observed signature.

## Limits

`Store` is a stand-in for the layout and the drop behaviour of the node database. rustc 1.95.0, opt-level 3, overflow
checks, thin LTO. ruint is the vendored 1.20.0. No gate changes.

## Reproduce

```sh
python3 -B research/work-items/RE-011-i3918-cached-slot-read/check.py            # saved bodies
python3 -B research/work-items/RE-011-i3918-cached-slot-read/check.py --rebuild  # builds again
```

A script takes the place of the linker and keeps the objects. Nothing is linked or run. The check also changes
every byte outside the fields in turn and requires that each change is found. Raw output: [offline.log](offline.log).
