# RE-008 · #3928 · Filtering current stake by active signer

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice C, ELF VAs. On base d3234f7d78 the staking inventory and all
window shards omit 0x42302d0..0x4230408. The question is how the
[open projection](../RE-008-i3928-stake-pretty-115/README.md) at
0x4224130 uses the active signer map.

## Observations

The projection calls 0x4224b30 via 0x64e8d08, constructs an iterator
over the map at state+16, and at 0x4224227 calls 0x3daca10. That
collector advances a ring by 40 or steps a tree. It takes the second
stake word at 0x3dacaad, copies the twenty-byte owner and passes
the pair to 0x42302d0 at 0x3dacad4. False resumes iteration at
0x3daca50. Later iterations inline the same decision. Compare the
load at 0x3dacc83 and calls at 0x3daccc1, 0x3dacc13 and 0x3dacddb.

The predicate dereferences the captured state and map, copies the owner,
and calls through 0x64e4f48. The [profile lookup](../RE-008-node115-staking-crate-map/protected-signer/)
at 0x3c3f5a0 returns the twenty bytes at profile+60 with tag 418.
The error arm calls 0x42320d0 and returns false. Tag 149 selects the
return at 0x423228a via entry 88 of the table at 0x7c7828.
For success the predicate searches the returned address in the tree
using twenty-byte memcmp, or checks the ring binary search result
for zero. It never tests the stake or the weight.

We infer that this keeps the original owner and current stake when
the owner's signer belongs to the active map. See the [two-word stake
layout](../../../src/node115-staking/src/delegation.rs). The mapping
can include a zero weight. The 312-byte FDE is an adapter predicate,
not the full projection. The view and capture types model the observed
borrows. The resolver is external and the test supplies a lookup model.
The 418-variant [error layout](../RE-012-node115-home-node-gate/model/l1/src/lib.rs)
supplies the Result niche. Its generic drop differs from the native
842-byte destructor. Only the reachable missing-profile return is
checked there. The predicate has no literal or jump-table relocations.

## Evidence

- Change types: non-ui
- Test results: Python 3.12, pyelftools 0.33, GNU objdump (-d -Mintel) and ar 2.42, rustc 1.95.0, edition 2024, opt-level 3, overflow checks on, 16 codegen units. The verifier pins all three Rust inputs and compares two unlinked rlib builds. The pytest runs the Rust tests with wrapped ring, multilevel tree, empty maps, absent owner, signer miss, last-byte distinctions and extreme stakes.
- Proof of change: [records.json](records.json) records 299/312 raw and 296/296 non-relocation bytes equal. [body.bin](body.bin) contains the original object section. Only zero four-byte RELA fields with addend -4 are excluded. GOTPCREL +57 and +128 bind the resolver and memcmp via RELATIVE and GLOB_DAT. PLT32 +263 and +280 bind error drop and ring search. The latter rebuilds at 439/439 outside five memcmp fields. Its existing 459-byte window earns no new credit.
- Runtime logs: [offline.log](offline.log) includes the wrong-owner build (297 bytes), an equal-code resolver substitution, swapped symbols, altered displacements, an opcode flip and the offline tests. Only the reconstruction runs.

```sh
p=research/work-items/RE-008-i3928-active-signer-filter-115
python3 "$p/verify.py" --rebuild
python3 -m pytest -q -s "$p/test_filter.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The next comparison is 0x4224130 itself. No additional caller, callee,
unwind, complete denominator or identity claim.
