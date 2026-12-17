# RE-008 · Reading a timeout certificate from a composite parent

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with the local RE-008
[QC reader](../RE-008-node115-consensus-qc-reader/README.md) and
[timeout writers](../RE-008-node115-consensus-timeout-writers/README.md).

## Evidence

Change types: non-ui

Proof of change: The [consensus prefix decoder](../../../src/node115-consensus/src/certificate_decode.rs)
now returns the verifier's timeout certificate, remaining input and charge.
The shared reader preserves the existing QC behavior. It hands completed
rows to the existing [stable normalization](../../../src/node115-certificate-long-sort/lib.rs).
The [independent comparison](tc.rs) uses a separate decoder with the pinned
QC and limb code and replaces whole entries in a BTreeMap. It converts up
to 64 unique keys to a queue. A successful read does not authenticate
signatures, select a validator set or establish quorum.

Test results: [Production integration cases](../../../src/node115-consensus/tests/timeout_certificate.rs)
round-trip a composite parent through the existing variant-0 block writer,
including a second, optional QC. They check truncation, counter overflow,
duplicate keys and the 20/21 and 64/65 row boundaries.
[Comparison cases](cases.rs) check the active error or complete result,
suffix including pointer, and byte charge. For 130 prefixes there are
396 budgets and an unlimited mode. Another 1,248 cases vary markers,
positions and lookahead, six use huge counts and 22 cover normalization.
All 52,886 comparisons passed in each run. These are local Rust comparisons.

Runtime logs: [Validation transcript](validation.txt). Run
`python3 -B research/work-items/RE-008-node115-consensus-timeout-reader/replay_timeout.py`
with the pinned bincode 2.0.1 crate in the offline Cargo cache. The replay
checks the archive member against the comparison object, runs only
independent code and uses the target as static input. The default Cargo
target is temporary. No keys, chain access, captured execution or external
network activity.

## Reader state and ownership

* At 0x5968f10 the first read at +0x25 is a compact u64. The nested QC
  at +0x40 precedes the 0x58258f0 vector call at +0x128. The latter takes
  0x5820c70 in RDX. The slot at 0x64df508 imports memcpy, used here for
  136 bytes. The first word read from the stream is stored at +136.
* The vector saves RDX in R14. A limited reader charges count times 104.
  The product overflow and addition carry both branch to +0x61 before the
  counter store at +0x58. An over-limit sum stays stored. The initial
  native allocation is capped at 0x2762 rows. The production decoder grows
  from completed rows only. It does not model allocator failure or capacity.
  Before each call through R14 the vector refunds 104 in limited mode.
  A failing callback leaves later rows reserved.
* The callback charges 20 for the signer, keeping a short address unconsumed.
  At +0xac it calls 0x542c290. That reader calls 0x5821250 once and
  0x5821540 twice. It then charges one and reads a raw byte. Thus the
  completed row costs 93 independent of integer widths. One QC vote and
  one TC vote with initial charge 7 reach 292 at reservation and finish at
  281. This includes the initial eight-byte TC round charge. The following
  optional QC is a separate read.
* 0x4dbf950 dispatches short and long sorts at 21 input rows and tests
  the retained count against 64 after 0x5b2e330. The
  [sort evidence](../RE-008-node115-certificate-long-sort/README.md)
  establishes the last-original-row rule. Duplicate signers retain the
  later round and signature together.

## Code and data gaps

[Records](records.json) retain raw Rust sections, object RELAs, target
FDE hashes and the checked instruction bytes. The replay also checks
the two dynamic imports, six relative slots and the complete refund
location record at 0x64b0ff0, including its path and line 93 column 13.
It rejects one changed pointer at each relative slot and the location.
The independently compiled reader still differs in extent.

| Routine | Target | Rust bytes | #115 bytes |
| --- | --- | ---: | ---: |
| TC prefix | 0x5968f10 | 576 | 886 |
| Row vector | 0x58258f0 | 747 | 693 |
| Row callback | 0x5820c70 | 419 | 469 |
| Round and signature | 0x542c290 | 462 | 617 |
| Normalization | 0x4dbf950 | 5,771 | 289 |

The comparison vector specializes its callback and the BTreeMap path
inlines insertion. The target calls through a register and sorts before
building storage. No mask, matched window or direct credit is assigned
for these functions. The reproduced inner QC still has 33 unequal bytes
outside relocation fields. Cleanup, exact compiled identity, complete
caller coverage and whole-ELF identity remain open.

## Integration blockers encountered during RE-008 validation

The downstream locked build could not compile the current checkout.
The existing address parser lacked a module declaration. The ABCI storage
update referenced the storage key builder without a dependency. The HTTP
fee-history decoder lacked direct serde dependencies and the CLI had no
match arm for the command version action. The changes bind the existing
local implementations and update only offline Cargo resolution. Root
version uses the existing #115 build stamp, child version uses the
qualified subcommand and existing package version.

The affected ABCI tests also required wiring the existing checkpoint,
reduction and byte-sidecar modules, reporting the restored root with its
original ordered tree, and using the [validated archive command](../RE-009-node115-daily-archive-tar-command/README.md).
Checkpoint writes withdraw the completion marker before replacement.
The reader checks entire unsigned metadata tokens and decodes the sidecar
from bytes. These repairs are tested separately and receive no consensus
window credit.

The registry check encountered stale pins and a collections overlap at
0x14c6b40. The collections verifier previously treated archived copies,
placement records and disassembly-only rows as new ownership claims.
The narrow check requires exact registered bounds and either an identical
snapshot, matched ID with both unlinked and target digests, or an
instruction-only record rehashing to the full target body. Conflicting
claims still fail. The current recovery packet was verified against both
local links before updating its digest. Wave 20 placements were regenerated
from the existing plan with identical IDs, extents, owners and target hashes.

The same ownership check resolves a serialization census collision at
0x4e0f0d0 with an instruction trace. Both census checks use
[the peer evidence helper](../../../tools/peer_comparisons.py). The
live verifier also found seven stale manifest entries. The validation
transcript lists the original and current digests. The QC replay, TTL
tests and ELF/FDE lookup tests were rerun against current inputs. Two
manifest-lookup tests used a one-character hash, causing validation to
reject the digest before reaching the lookup. The fixtures now use
64 hex digits and retain a separate malformed-digest control. The
review packet's seven pinned prior inputs and the serialization census
note were checked against their manifests. No frozen input changed.
