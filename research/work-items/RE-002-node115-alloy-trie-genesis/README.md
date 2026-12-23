# RE-002 node 115: alloy-genesis GenesisAccount into an alloy-trie TrieAccount

Status: **3 functions, 3,195 B, equal outside relocation fields; 2 windows (2,682 B) registered here; one near miss (storage_root_unhashed) not registered.**
One rustc 1.95.0 cargo release build of a probe that converts an alloy-genesis 2.1.1 `GenesisAccount` into an
alloy-trie 0.9.5 `TrieAccount` (ThinLTO, default codegen units, prefixed jemalloc, the alloy-evm crypto features of
the node) reproduces three complete node 115 FDEs. Exception tables are equal; referenced constants, panic Locations
and vtables are equal; every relocation operand resolves consistently. This packet closes no gate. All three are
published-crate code (alloy-genesis, alloy-trie and the alloc/core code instantiated for them): they are registered
with dependency `vendored-crates` under component `foundation`, and are no first-party credit.

## Observations (from [records.json](records.json); raw commands and outputs in [offline.log](offline.log))

| Window | Bytes | Function |
| --- | ---: | --- |
| 0x144a970 | 806 | `<TrieAccount as From<GenesisAccount>>::from` (alloy-genesis 2.1.1 src/lib.rs) |
| 0x1449600 | 1,876 | `Vec<(B256, U256)>::from_iter` over the filtered and hashed storage map, inside `alloy_trie::root::storage_root_unhashed` |
| 0x5bd06a0 | 513 | `drop_in_place::<Option<alloy_trie::proof::ProofRetainer>>` |

- 0x5bd06a0 has the same code and call destinations as 0x143aa90, which another packet registers
  (node115-i3929-hse2-143aa90). Its own extent 0x5bd06a0 is already registered by dep-revm-foldhash-journal
  (node115-revm-foldhash-5bd06a0, a published-crate rebuild that landed first), so this packet registers no window
  for it; the record stays in records.json as reproduced evidence only.
- 0x144bd00 (`drop_in_place::<HashBuilder>`, 501 B) is also equal in this build, but it is already registered
  (node115-w20-unattributed-a-144bd00); the discovery search skips registered extents, so it is not claimed here.
- Versions: the probe uses the Cargo.lock of RE-002-node115-alloy-evm-tx-env plus alloy-genesis 2.1.1 and
  alloy-trie 0.9.5 (versions.tsv allows 0.9.4 or 0.9.5), with nybbles pinned to 0.4.8 and arrayvec to 0.7.8, the
  versions RE-002-node115-data-objects/versions.tsv allows (nybbles 0.4.8 only; arrayvec 0.7.4, 0.7.8 or 0.7.9).

## Near miss: storage_root_unhashed 0x144b500 (1,848 B), not registered

`alloy_trie::root::storage_root_unhashed` for this iterator builds 1,848 B, the node length, but is rejected: two
instructions of the U256 RLP encoding (`lea rsi,[rsp+rbx]; add rsi,0xc0`) come before `mov ebp,edx; or bpl,0x80`
in the node and after them in the build. control.py prints the comparison; offline.log has these runs:

- arrayvec 0.7.9 gives 1,840 B: the node also stores a zero dword in one cleanup pad (inferred to be the ArrayVec
  length), which the 0.7.9 build does not. arrayvec 0.7.4 and 0.7.8 give 1,848 B with the reorder above. So arrayvec in the node is not 0.7.9.
- ruint 1.21.1 instead of 1.20.0: 1,848 B, worse (its bit_len code differs).
- alloy-rlp older than 0.3.14 does not resolve with alloy-primitives 1.7.3.

Inferences, not shown: the reorder is an instruction-scheduling difference, so the cause is likely in how this
function is inlined or partitioned in the node, not in its source.

## Unknowns

- Which first-party code converts genesis accounts (callers of 0x144a970) is not established here.

## Reproduce

`python3 rebuild.py` replays bodies.bin against the node. `python3 rebuild.py --build DIR` recompiles (needs rustc
1.95.0 and the crates.io sources in Cargo.lock; the build helper crates are vendored paths in this repository).
`python3 control.py DIR` compares storage_root_unhashed of a build in DIR. The comparison is the one of
RE-002-node115-alloy-evm-tx-env (vtable slots, crates.io Locations, `.rodata.cstN` cut).
`tests/test_node115_alloy_trie_genesis.py` checks the replay, the rejection of a changed byte or table, and the
registry rows.
