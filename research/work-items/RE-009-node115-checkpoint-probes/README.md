# RE-009 · Checkpoint metadata and argument-cache observations

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` plus local storage work.

## Observations

The complete bodies at 0x1500a60 and 0x1500d20 call the same metadata
slot twice at +0x1d and +0x92. Tag 2 on the first result goes directly to
the error release and false result. On the second failure the load at
+0xa9 reads 0x64f01d8. The cold path supplies 0x64f01c0 to the Once
initialization. The second successful result supplies the mode bits for
comparison with 0x4000 or 0x8000. The first successful result never
supplies those bits. These predicates already have
[byte evidence](../RE-009-node115-checkpoint-home-selection/README.md).

The listing mapper at 0x150bad0 has its own
[single metadata call](../RE-009-node115-checkpoint-listing/README.md).
The outer directory and both marker predicates instead use the two
lookups above. Each scan calls 0x15623e0 with no suffix before probing
markers. The [numeric path helper](../RE-001-node115-foundation-paths/README.md)
strips the base prefix, parses unsigned heights and renders canonical
paths. Different spellings can produce repeated paths. The global marker
short-circuits on success. Only a failed check reaches the EVM marker.

| Caller | Entry | Scan error | Rejected row | Nonempty result |
| --- | --- | --- | --- | --- |
| 0x4468c20 | 0x4468c34 | 0x4468c68 | via 0x4468e30 | via 0x4468e30 |
| 0x4468e30 | — | — | 0x4469394, 0x446939e | 0x4469473 |
| 0x25d3f20 | 0x25d3f3c | 0x25d408f | 0x25d44be, 0x25d44c8 | 0x25d4590 |
| 0x59ffa30 | 0x59ffa4c | 0x59ffb9f | 0x59fffce, 0x59fffd8 | 0x5a000a0 |

Each address in the body of this table reads the same state word as
[owner release](../RE-009-node115-owned-dir-lifetime/README.md) at
0x169678c. Counts describe reads, even when initialization already ran.
The code at 0x4468c66 distinguishes a scan failure from a later miss
when looking for the requested height.

## Implementation and proof

The checkpoint-discovery crate now repeats the probes, reuses numeric
normalization and observes the cache at the sites above. DbHome supplies
OwnedDbDir::initialize_build_mode. The standalone API uses a local
instance of the existing base argument cache. The two instances are
distinct when the standalone and DbHome APIs are mixed. The supplied
path adapter trims redundant trailing separators for the standalone API.
Native callers format a directory ending in /checkpoint.

Run `bash research/work-items/RE-009-node115-checkpoint-probes/check.sh`
from the root with Rust 1.95.0, locked dependencies cached and the local
RocksDB build inputs available. The verifier decodes seven full FDEs
and checks the branches, slot bindings and 18 state loads. It redirects
each load by flipping a displacement bit and requires rejection.
trace.json records addresses, sizes, hashes and instruction counts.

The filesystem tests control replacement and disappearance between reads.
They also cover first-read errors, a dangling global link, a live EVM
link, duplicate heights, all-rejected and mixed sets, missing heights and
cache-call counts. validation.txt contains offline results. No captured
node or visor ran. An initial trailing-separator test failed before
the shared prefix correction. No concurrent filesystem equivalence or
new first-party byte match is claimed. The scanner callers still differ
in frame layout and cleanup code.
