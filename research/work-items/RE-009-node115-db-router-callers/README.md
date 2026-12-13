# RE-009 • DbHub callers and RPC storage table construction

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
This extends the [table construction packet](../RE-009-node115-db-router-construction/README.md)
and the [writer owner list](../RE-008-line-writer-owners-115/README.md).
The storage attribution follows the construction and ownership of three
DbHub tables. No original file name or RPC method is inferred for the group.

## Direct references

The verifier scans .text for E8/E9 rel32 references to the six entry
addresses, checks RELATIVE destinations, decodes the complete caller FDEs
and checks the selector, register transfer and call at instruction boundaries.
Each entry has one such direct reference. Indirect calls remain possible.
The two-character prefixes come from the target tables. The widths refer
to entries in the optional in-memory trees. All six selectors exceed the
cutoff of 20, so none of these six calls populates a pending tree.

| Call | Router | Kind | Prefix | Tree stride | Next operation |
| --- | --- | --- | --- | ---: | --- |
| 0x38c284a | 0x3d4cbe0 | 26 EvmStateAccounts | Ea | 36 | 0x3c27f30 |
| 0x38c287c | 0x3d4c7c0 | 27 EvmStateContracts | Ec | 48 | 0x3c284f0 |
| 0x38c28ae | 0x3d4d000 | 28 EvmStateStorage | Es | 72 | 0x3c28210 |
| 0x51d04e1 | 0x57c5cf0 | 23 EvmBlocks | Eb | 32 | 0x5b57a00 |
| 0x5b57a26 | 0x57c58d0 | 21 EvmTxs | Et | 48 | Group +0 |
| 0x5b57a3b | 0x57c6110 | 22 EvmBlockNumbers | En | 48 | Group +0xf8 |

At 0x38c2690 the three wrappers take the route at rsp+0x930 and separate
[hash inputs](../RE-011-evm-db-checkpoint-hashes-115/README.md) at
rsp+0x3570, +0x3d88 and +0x2450 respectively. On tag 1 each copies 248
bytes and then 2,064 bytes from input+8 to result+248. The fallback zeroes
2,064 bytes and passes 1,000,000 in edx to a distinct helper for each table.
The verifier records these calls. It does not establish a unit for this
argument, validate the fallbacks or claim a match for the wrappers.

## RPC table ownership

At 0x51d04f9 the caller passes the same hub and the just-built blocks
route. The 326-byte function at 0x5b57a00 constructs transactions and
numbers, takes ownership of blocks and always constructs a fourth writer.
It calls the daily and hourly constructors with the leaf
`evm_block_and_receipts` at 0x93ed59 and sets the byte at writer+0xaa.
This remains true when the optional DHS writers in the routes are disabled.
The flag name in Rust is inferred. No flush operation is exercised.
A separate path at 0x51d06e4 uses another copy of the leaf at 0x91fd49
and sets ebx to 2. The fixture only models the table-backed path.

The 920-byte result has routes at 0, 248 and 496 and the 176-byte writer
at 744. Its landing pads call the blocks destructor at 0x5b0a510, numbers
at 0x5b27940 and transactions at 0x5b0d4b0 according to initialization
state. Each releases the prefix allocation, shared handle, optional writer
and optional tree in this order. This refines the earlier physical layout
projection. It places the pending tree last in Rust declaration order
while keeping its discriminant at offset zero.

## Evidence

Change types: non-ui

Test results: Rust 1.95.0 ThinLTO with overflow checks on Linux x86-64,
Capstone 5.0.7 and GNU nm. Run offline with the locked dependencies cached.

```sh
p=research/work-items/RE-009-node115-db-router-callers
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: All six synthetic profiles acquire and drop the group twice.
Checks cover shared handle identity, reference counts, prefix and type,
writer gating, hourly paths, the extra flag and all four result offsets.
The harness uses the repository's fixture stores. No captured code ran.

[Records](records.json) preserve complete target bodies and offsets into
[rebuilt.hex](rebuilt.hex). The whole constructor matches with 280 of 326
bytes equal raw and all 274 bytes outside 13 four-byte PC32, PLT32 and
GOTPCREL fields equal. Every field has addend -4. The verifier checks each
destination and rejects one single-bit change at every byte position.
Anonymous data symbol hashes are omitted in the printed bindings.

The transactions and numbers routes share one specialized Rust body
(794 vs 1,056 bytes) and one release helper (158 vs 153). Blocks release
also differs at 158 vs 153. The Rust cleanup compares against INT64_MIN
where the target tests the sign bit. These differences, the writer internals,
tree type split, transitive calls, unwind metadata, data placement and
whole-ELF identity remain open. The group is outside the 21 db/src
location-bearing FDEs. It adds one storage match without closing any of
those 21 or changing a milestone.

Runtime logs: [Offline validation](validation.txt).
