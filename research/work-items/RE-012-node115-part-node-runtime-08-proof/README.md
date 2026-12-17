# RE-012 #3927 · node-runtime-08 · owned Peers collections

Linux AMD64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. Static analysis only. The captured executable was never run.

## Evidence

Change types: non-ui

Proof of change: Previously `src/node115-peers-response-set/src/lib.rs` kept
two vectors and only reported a storage choice. New `decode_collection`
builds a compact deque or ordered tree directly from decoded rows. The
indexed API stays available for callers needing winner positions. The first
in-place attempt failed make verify because the prior packet pins lib.rs
and tests/corpus.rs. Both were restored. The implementation lives in
`src/node115-peers-response-set/owned/src/lib.rs` with path dependencies
on the indexed crate for limits and errors and the composed response
decoder for rows. The parent also uses the V2 envelope and frame/LZ4 reader.
The new library takes deframed payloads. Tests use the real frame/LZ4
reader. Parent tests/api.rs and tests/corpus.rs exercise the indexed API.
New owned/tests/collection.rs compares all successful frozen cases and
checks storage and corruption boundaries.

Runtime logs: [offline.log](offline.log) contains the selected raw instructions,
relocations, compiler and test results. Run from the repository root with
Python 3.11+, Capstone 5.0.7, pyelftools 0.32 and Rust 1.95.0.

```sh
p=research/work-items/RE-012-node115-part-node-runtime-08-proof
make doctor
make verify
python3 "$p/verify.py" >work/peers08.log
diff -u "$p/offline.log" work/peers08.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Test results: The verifier builds both crates in a temporary directory
under work with two jobs, runs nine integration tests and checks the release
object. Exact Cargo commands appear in the log. The 229-case frozen corpus
includes 195 successes, 41 of them trees. New checks include 66 rows reduced
to 64 and 67 reduced to 65, three equal keys with changing flag/value,
trailing data and a final duplicate whose boolean changes from 1 to 2.
The last input must fail before collection. A separate in-memory mutation of
the ELF comparison immediate from 64 to 65 must fail the instruction check.

## Observed control flow

The seed catalogue has no candidates. The verifier uses record addresses
from work/index/node-115-fde.tsv, reads signed PC-relative starts and spans
from seven actual FDEs, disassembles the full extents and checks all direct
jump destinations against instruction starts in each body. It checks focused
call edges and four RELATIVE slots. It does not recover indirect branch
destinations in general or parse exception tables.

* The call at 0x2e467ea enters 0x2dd2980. Its caller maps zero to 4 and
  nonzero to 5. The wrapper skips collection on vector tag other than 0x12.
  The insertion call at 0x2dd2a76 uses 0x26ca410. The first long sort uses
  slot 0x64e8678. The [prior tie analysis](../RE-012-node115-peers-response-set/TIES.md)
  explains why exchanging complete rows during stable dedup keeps the last.
* At 0x2dd2b3d unsigned kept count <=64 jumps via 0x2dd2b82 to the same
  construction as counts 0 and 1. Head and minimum capacity are zero.
  0x24d6e80 returns for capacity <= max(length, minimum). With head zero
  and positive length below capacity, head + length equals the requested
  size, so 0x24d6eb8 clears DL and 0x24d6ed1 leads to 0x24d6f25.
  Zero head is <= capacity minus length. Thus 0x24d6f2e bypasses movement.
  0x24d6f90 requests 24 times kept length and success updates pointer and
  capacity. Empty with spare capacity takes 0x24d6fab, releases the old
  allocation and stores pointer value 8 and capacity zero. Reachability of
  spare capacity for empty wire input is unproved.
* Above 64, the wrapper passes identical base and current pointers plus
  end = base + 24 times kept count to 0x23a3800. Its call at 0x23a3813
  enters 0x22c48d0. Equal pointers take 0x22c4986, bypassing the half-capacity
  test even after heavy duplication. Shifting the distance right three and
  multiplying by the inverse of three modulo 2^64 recovers kept count.
  The helper returns original capacity, base and this count. Since count
  exceeds 64, 0x23a390c always takes the second long sort at 0x23a3945
  through 0x64e52d8 to 0x4f3ac90. It then requests 232 bytes, initializes
  the leaf and calls 0x1d0e4d0. The insertion edge at 0x23a391e belongs
  to the general helper and cannot be reached here.

## Interpretation and limits

The container and allocator names are inferred from these paths and existing
[deque](../RE-002-node115-collections-peer-relocations/README.md),
[tree](../RE-001-node115-alt-l1map-bulk/README.md),
[driftsort](../RE-002-node115-hashbrown-collections-drift-link/README.md)
and [allocator](../RE-002-node115-jemalloc-source-link/README.md) comparisons.
Rust 1.95.0 emits unsigned below 65, two different driftsort relocations,
a realloc edge and the same 232-byte request. The two leaf initialization
stores match 20/20 raw bytes without masks in an already covered helper.
The second sort is implicit in BTreeMap collection on this toolchain.

An exploratory independent layout probe failed full identity (one optimized
variant emitted 551 bytes versus 599, including different swap lowering
and cleanup). The shipped conversion emits 2557 bytes with inlined helpers
and a different input boundary. Zero new full FDE matches or registerable
windows. 0x2dd2980 remains open and 0x26ca410 is already covered. Compiler
offset checks are specific to the recorded build. No inference of whole
ELF identity, allocator ABI, OOM/unwind equivalence, exact tree internals,
downstream consumption or live protocol behavior. No gates changed.
Base revision for the tested patch: `03277004f0a6849323ff9bb44abe6c78e3a66f72`.
