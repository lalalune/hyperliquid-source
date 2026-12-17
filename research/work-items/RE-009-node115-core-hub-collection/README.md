# RE-009 • Collecting the two native core handles

Linux x86-64 node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` plus local storage work.

## Observed chain

At 0x4e33ffd the constructor stores adjacent shard bytes 00 01.
The call at 0x4e3401d goes to 0x5165970. Its first call at 0x5165983
collects the pairs in a vector via 0x5b77f30. The vector builder reaches
the [core fold](../RE-009-node115-native-hub-fold/README.md) at 0x543e5b0,
then the native open at 0x57c6530. The cleanup calls at 0x5165aba and
0x5165acf share the vector release at 0x51b2290. That release and both
reference releases in bulk insertion lead to the database destructor
at 0x1697b60. These edges distinguish the collection from similarly
sized maps of registered directories.

An empty vector bypasses tree allocation. A single element skips sorting.
At 0x5165a76 the threshold is 21. With two entries the core constructor
uses insertion sort at 0x53ea0e0. The larger-input arm goes through
0x64eba90 to 0x4f3d760. Its call at 0x4f3d828 enters 0x4f7dfc0.
That generic fallback is present in the binary. No run of this two-shard
fixture is claimed to have exercised it.

## Rust comparison

The previous 369-byte collector used a direct call to driftsort_main.
Building the concrete native core entry in a separate library with eight
codegen units produced the indirect call at +0x137. The fixture also
copies handles into a second map and verifies the Arc pointers. It uses
the production Rust reconstruction and the prior synthetic failure controls.

| FDE | Library | Bytes | Raw equal | Four-byte fields |
| --- | --- | ---: | ---: | ---: |
| 0x5165970 | alloc BTreeMap from_iter | 370 | 326 | 12 |
| 0x4f7dfc0 | core stable drift sort | 1,436 | 1,412 | 6 |

[Records](records.json) retain the target bytes and hashes, source
relocations and bindings. [Object bytes](rebuilt.hex) are unpatched.
Only actual PLT32 and GOTPCREL fields are masked. The verifier checks
all destinations independently and flips one bit at every target byte
position. Six previously matched callees are checked again with no
additional credit. Both new windows are library code. First-party
identity, transitive helper equality and whole-ELF identity remain open.
The hub is 1,030 versus 949 bytes, the fold in this build is 452 versus
451 and the 1,614-byte quicksort at 0x4ea2a00 differs outside relocations.
The earlier fold build and its matched 451-byte projection are preserved.

## Evidence

Change types: non-ui

Run `bash research/work-items/RE-009-node115-core-hub-collection/check.sh`
with locked dependencies and native prerequisites cached. The
[offline logs](validation.txt) show two target directories. Each uses
a fresh synthetic root with real RocksDB files. The fixture checks
surviving handles, last-owner release, failure of the second open,
a blocked parent, zero cache and persisted keys after reopening both
core shards. Only the independent Rust build runs.
