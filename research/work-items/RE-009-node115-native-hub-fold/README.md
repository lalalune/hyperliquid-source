# RE-009 · Native shard groups and partial construction

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.

How many opens does each group attempt, and who owns a database when
construction stops early? The [earlier hub experiment](../RE-009-node115-db-hub-ownership/README.md)
used arrays of length one and two. The one-element case left a 368-byte
fold against 335. [OwnedHome::into_hub](../../../src/node115-db/rocksdb-checkpoint/hub.rs)
now consumes an owned home, initializes the same build-mode cell as the
directory destructor, checks the parent and opens native shard handles.
The [native options and pinning](../RE-009-node115-owned-native-open/README.md)
and the [restore handoff](../RE-009-node115-owned-evm-restore/README.md)
supply the surrounding paths. The three-shard open_all test fixture remains
a separate helper.

## Observations

At 0x38b3b94 the constructor writes byte 2 at rsp+0x88. It passes
rsp+0x78 to 0x37befd0. The fold loads one byte at +16 and tests for 3.
That tag skips the open and goes directly to storing the count. The
ordinary arm loads the cache pair through the second pointer, passes
the shard to 0x4524660 and places the 88-byte result after two counters.
The 104-byte allocation at 0x37bf06e is followed by a store of the
shard and pointer at offsets 0 and 8 of a 16-byte entry. The count
increases only after those stores. The cleanup call at 0x37bf109 uses
the temporary ArcInner at rsp+8.

The core constructor writes the range 0..2 and bytes 00 01 at
0x4e33feb–0x4e33ffd. The call sequence is 0x5165970 → 0x5b77f30 →
0x543e5b0. Its open at 0x543e63e reaches 0x57c6530. The cleanup call at
0x543e758 reaches 0x563bed0. The reconstruction uses a two-element array
here and std::iter::once for EVM. An Option iterator also produced the
one-byte state in a separate experiment. The original expression is unknown.

Both ArcInner drops clear the family map via 0x5c40c00, call rocksdb_close
through 0x64e20f8 → 0x5d35a10 and release the map, path and options. The
directory pointer at +96 can be absent. For a last reference, both the
tail transfer and the unwind arm use 0x64e2100 → 0x1697d00. The distinct
normal release after an Arc becomes live is at 0x1697b60. The probe
exercises the failure of a subsequent open. The allocation failure
landing pads are checked statically only.

## Compiled comparisons

[Records](records.json) include all attempts in the two final build
contexts. [Raw object bytes](rebuilt.hex) follow record order. The
[verifier](verify_fold.py) resolves the two Rust constructors through
their map, vector where present, and fold references. It uses the live
ELF symbols and the actual child relocation in each object. For matches
it checks every four-byte PLT32 or GOTPCREL operand, addend −4, against
a decoded operand and the expected ordered destinations. Slot contents
and the unwind PLT import are checked separately.

| New Rust dependency body | Target | Bytes | Equal raw |
| --- | --- | ---: | ---: |
| EVM fold | 0x37befd0 | 335 | 309 |
| EVM temporary database drop | 0x38fbf60 | 351 | 283 |
| Core temporary database drop | 0x563bed0 | 351 | 296 |
| Core options drop | 0x5b21a70 | 161 | 139 |
| Core optional block options drop | 0x5b09f60 | 31 | 28 |

The local-module build matches the two folds. Its ArcInner drops
are 350 bytes with direct directory release. The linked-library build
matches the two 351-byte drops. Its folds are one byte longer with
indirect opens. Each build uses the same source and independent native
fixture. No combined executable match is claimed. Six other matching
comparisons already have coverage. The five new windows add 1,229
dependency bytes, 1,055 equal raw. No new first-party or gate credit.

The inline build-mode accessor trial changed the previously matched
286-byte directory release to 280 bytes. Keeping that accessor out of
line restored the full match. The final builds changed compiler symbol
names in the earlier hub, native open and restore records. The
[symbol diff](symbols.diff) retains their original names. Rebuilt
instruction bytes, operands, target bytes and prior comparison results
are unchanged. The logs identify both record hashes for each packet.

The two complete constructors, native opens and 369/370-byte core
collection still differ. The EVM family map drop at 0x38f8cd0 measures
965 bytes against 255. The core copy at 0x52474b0 matches. Rendered
paths are supplied by the caller. Configuration-driven default path
selection, precise error wrapping, native C++ identity, live restarts
and historical state compatibility remain outside the experiment.

## Evidence

Change types: non-ui

Test results: Two target directories on Linux x86-64, Rust 1.95.0,
release ThinLTO with overflow checks. Twenty complete FDEs decoded.
128 changed instructions or entries and 82 masked redirects rejected.
Each binary reproduced its own digest across the two directories.

Proof of change: The [probe](probe.rs) checks both shard groups, database
paths, retained leases after dropping the hub, release of the independent
Rpc lease, duplicate ownership rejection, and reads after reopening with
a zero override. A file in the Rpc position causes failure after Exchange
creates CURRENT. It is preserved. Removing it permits an immediate retry
of both opens. A blocked parent also releases the EVM lease.

Runtime logs: [Static and synthetic native results](validation.txt).
The captured binary was read only. With the locked dependencies cached,
run from the repository root

```sh
set -e
p=research/work-items/RE-009-node115-native-hub-fold
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
