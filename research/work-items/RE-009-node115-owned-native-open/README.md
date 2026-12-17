# RE-009 · Owned RocksDB opens and last-handle release

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
The [Rust implementation](../../../src/node115-db/rocksdb-checkpoint/owned.rs)
connects the process-local directory registry to the native checkpoint
and read fixtures. The [shard profiles](../../../src/node115-db/src/rocks_db.rs)
and synthetic KV tests now use one family on all three shards.

## Which family is opened?

This corrects two inferences in the earlier [profile study](../RE-009-node115-rocksdb-profiles-and-apply-block-lifecycle/README.md).
The presence of the multi-family code in a generic callee and the three
EVM names in the binary had suggested opening extra column families.
Following the actual arguments resolves the ambiguity.

* At 0x45246f4 the EVM path takes a value from the selected map node,
  increments its strong count and calls the group guard at 0x452470c.
  0x452486b and 0x4524870 load the path from owner +24 and +32.
  0x452487f clears R8D and 0x4524882 calls 0x3d5ed10.
* 0x3d5ed24 saves R8 in R14. The branch at 0x3d5ed4b takes the empty
  allocation arm. The length at rsp+0x158 and accumulator at rsp+0x80
  start at zero. The fold called at 0x3d5edb7 receives R14 in RDI and
  rsp+0x78 in RDX. It jumps from 0x37bee88 to 0x37bef53, storing the
  unchanged accumulator through the pointer to rsp+0x158.
* 0x3d5edcc and 0x3d5edd4 copy that length to rsp+0x110. 0x3d5ee28
  loads RBP. After path conversion and directory setup, 0x3d5f0af tests
  RBP. Zero selects 0x3d5f2a8. The call at 0x3d5f2c3 uses 0x64e6f90
  → 0x5d33cb0, rocksdb_open. The other call at 0x3d5f652 uses 0x64e96d0
  → 0x5d39590, rocksdb_open_column_families. The empty arm bypasses it.
* The core path calls 0x5828940 at 0x57c69b4. Its call at 0x582896e
  uses the same plain open slot. 0x5d35a10 is rocksdb_close, identified
  by the last-reference drop below. The names here follow the Rust
  object relocations and call contexts. Short C wrapper bodies can collide.

The [three EVM constructors](../RE-009-node115-db-router-callers/README.md)
use selectors 26, 27 and 28 with the same R13 argument and shard 2.
The prefix table gives Ea, Ec and Es. The [checkpoint test](../RE-009-node115-rocksdb-checkpoint-properties/probe.rs)
uses the same synthetic suffix for all three keys and checks the family
list on the source and each copy. The actual suffixes, value codecs and
state-root inputs are outside this result.

## Ownership and resource order

The EVM and core defaults are 2 and 16 GiB. An override is converted from
GiB to MiB and then bytes with saturating multiplication. The block sizes
are 16 and 32 KiB respectively. Both paths set create-if-missing to 1
and write-buffer size to 128 MiB before installing the block table factory.
The verifier pairs the first eight native option operations in each
rebuilt open with the node calls and follows the slots.

The [owned result](../RE-009-node115-owned-db-result/README.md) stores the
directory reference at result +80 at 0x45248c9 and 0x57c6ae0. A default
rocksdb 0.21.0 DB measured 80 bytes and the owned result 88. Enabling
multi-threaded-cf in the earlier trial gave a 104-byte owned result.
The binding's column-family synchronization mode and the number of
families opened are separate questions.

The [hub handle trees](../RE-009-node115-db-hub-ownership/README.md) release
via 0x64e20f0 → 0x1697b60. Relative to the Arc allocation the destructor
clears the handle map at +72, closes the pointer at +64 via 0x64e20f8,
drops the cleared map, frees the path, and drops 32-byte option records.
Only then does 0x1697be0 read the optional owner at +96. A non-null last
reference invokes 0x1697d00 via 0x64e2100. The weak release uses allocation
size 0x68. The Rust wrapper keeps its fields private and declares the DB
first so a borrower cannot move it past the owner.

## Measurement and gaps

[Records](records.json) include target bytes, compiler operands and body
hashes. [Rebuilt bytes](rebuilt.hex) are concatenated in record order.
The verifier decodes 24 complete FDEs. Nineteen dependency bodies match,
3,843 raw bytes out of 4,206. Only four-byte PC32, PLT32 and GOTPCREL
relocations with addend −4 are masked. Direct descendants, the unwind
entry, slots, path literal and source locations are checked separately.
Four bodies already have registered evidence. Fifteen add 1,820 dependency
bytes. There is no new first-party byte credit here.

| Excluded function | Rebuild | Target | Observation |
| --- | ---: | ---: | --- |
| EVM open 0x4524660 | 1,143 | 1,147 | Different cache control flow and call forms |
| Core open 0x57c6530 | 1,148 | 2,948 | The rebuild shares an outlined open helper |
| open_cf 0x3d5ed10 | 5,661 | 5,661 | 5,170 raw equal, two non-relocation differences |

At offsets 581 and 4,914 the rebuilt helper uses MOV where the target
uses LEA before calls to 0x3d57fc0 on directory-error paths. Both
differences remain unmasked. The two native open references are verified
separately. Remaining operands of this excluded body, native C++ internals,
whole-ELF layout, production home rendering, diagnostics and snapshot
compatibility with real chain state remain unverified. No milestone changes.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Rust 1.95.0, release ThinLTO with overflow
checks, Capstone 5.0.7. The verifier rejected 116 changed instructions
and 16 redirected slots. Each matched body also rejects an entry mutation.

Proof of change: The [probe](probe.rs) checks all three shards, failed
concurrent opens, survival after dropping the home, final release, reopening
with an override, absent owners before the group guard, a file in place of
a directory and rejection of an extra named family without deleting it.

Runtime logs: [Offline validation](validation.txt). Independent Rust code
and the cached native libraries ran on fresh synthetic trees only. No
captured code ran. The archives are the same ones used by the checkpoint
probe. No independent C++ rebuild or binary-equivalence claim is made.

Run from the repository root with the locked dependencies cached. Use a
private build directory whose full path does not contain lowercase
`checkpoint`. The owner guard checks the rendered path.

```sh
set -e
a=research/work-items/RE-009-node115-owned-native-open
bash "$a/check.sh"
(cd "$a" && sha256sum -c MANIFEST.sha256)
```
