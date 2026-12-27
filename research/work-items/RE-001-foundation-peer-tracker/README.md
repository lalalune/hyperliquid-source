# RE-001 #3906 | Peer limiter reading the shared configuration watcher

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Addresses are ELF VAs before load bias. Analysis of the original is static.
The only executed programs under comparison are synthetic Rust tests.

## Question and evidence

Does the same Foundation [file tracker](../RE-001-foundation-tracker-bindings/base/src/file_mod_time_tracker.rs)
that explains the IP diagnostic also fit the entire peer charge operation?
[peer.rs](peer.rs) compiles against that exact module. The 400-instruction
operation spans `[0x595ec00,0x595f2d7)` in FDE 0x1390e64. As in the
[listener counter analysis](../RE-012-peer-limiter-counter-policy-115/),
the owner is transport. Credit applies once to that operation.

* Direct calls at 0x2af8f42 and 0x2af8fda in 0x2af8be0 use budgets 10,000
  and 1,000,000. The [listener packet](../RE-001-node115-consensus-listener-peer-admission/)
  covers dispatch after the return. Replay also checks the direct call at
  0x2af9d31 in 0x2af9c10. Its request classification remains open.
* A 20-byte key in the [ordered tree](../RE-001-consensus-limiter-key-tree-115/)
  bypasses accounting before the lock. Otherwise a zero amount becomes one.
  The mutex is at the second argument and the 512-byte owner starts eight
  bytes later. The caller computes a nonnegative millisecond timestamp,
  divides by the period at mutex +0x160 and advances +0x168 on a strict
  increase. The [timed operation](../RE-001-node115-foundation-bucket-run/)
  at 0x5617fc0 receives the decision at byte 32 of its record.
* The predicate at mutex +0x170 can bypass the table update after the
  time decision. The limit is ten times the budget modulo 2^64. The
  floating comparison converts the limit as signed at 0x595f03b. The
  final rejection comparison at 0x595f16c is unsigned and strict. Usage
  and count saturate. The two selects at 0x595f005 and 0x595f009 match
  the source form used in the [IP counter](../RE-001-foundation-tracker-bindings/).
* The tracker at mutex +0x30 supplies the factor at +0x48. A retained
  error at +0x68 triggers a report through GOT slot 0x64e0b18 before
  the saturating product comparison. The diagnostic at 0x443c67 and
  Location at 0x64b0c18 resolve to the same message and path as in
  the IP operation, line 62 column 13. This read preserves the error.
  First rejection can invoke the [clocked writer](../RE-008-node115-clocked-consensus-records/)
  at 0x4e3e440. Both the ordinary and unwind exits release the guard.

The direct calls, FDEs, constants, byte widths and offsets are observations.
The source names, grouping and Rust types are inferences. In particular,
[report.rs](report.rs) models the positive period as a NonZeroU64.
Division by zero and malformed container representations are outside the
claim. The 20-byte key is an opaque fixed-width value.

## Comparison

| Measurement | Equal bytes |
|---|---:|
| Unlinked Rust STT_FUNC | 1665 / 1751 |
| Outside 24 four-byte ET_REL fields | 1655 / 1655 |
| Placed Rust body, no mask | 1751 / 1751 |
| Placed CIE and FDE including padding | 32 / 32 and 84 / 84 |
| LSDA including three padding bytes | 48 / 48 |
| Referenced data, including shared records | 164 / 164 |

Two clean builds gave the same [compiler export](compiler.json). Export
reads the relocatable and linked probes without the target. It retains
symbol identities by first-use ordinal, stripping variable Rust and LLVM
hashes and constant-pool unit/anonymous numbers as in the IP packet.
[verify.py](verify.py) requires a zero placeholder and a matching kind,
addend and role for each PC32, PLT32 and GOTPCREL field. It writes signed
little-endian `S + A - P` with addend -4 into the compiler body and compares
the result to the authenticated ELF. It also checks the memcmp import,
the unwind PLT jump, RELATIVE slots, all three caller edges and the six
exception regions at 0x3dae48. The personality pointer in CIE 0x103d604
resolves via 0x64efa28. [records.json](records.json) retains raw difference
offsets, bindings and metrics. [bodies.bin](bodies.bin) contains the placed
function. [data.bin](data.bin) contains the compiler data. The two new
data records are the 14-byte label `reset_counters` at 0x938671 and the
16-byte pair of binary64 values 0.01 and 0.05 at 0x453530.

A local time calculation initially emitted 1726 bytes. Passing the
whole period to the inline advancement method, using the same timestamp
expression as node115-base, reproduces the separate address calculation
at 0x595ed9a. The caller also needs ordinary inlining of the charge
operation, an inline key hash and a shared external reserve specialization.
The test harness retains separate map users and the writer return slot.
These are compiler witnesses. The private compilation settings remain unknown.

Two retained counterexamples separate code and data coverage. Removing
the minimum charge emits 1741 bytes with 24 references. It receives no
aligned score. A threshold of 0.02 instead of 0.01 leaves the full code
identical and changes byte six of the pair. Data verification rejects it.

## Reproduce

From the root use Linux x86-64, Rust 1.95.0 and Python 3.12 with the
[tracker harness](../RE-001-node115-foundation-tracker-load-or-default/harness/Cargo.lock)
dependencies available offline. [build.sh](build.sh) builds the shared
watcher in fresh scratch and takes parking_lot from the locked net-utils
graph. [compile.sh](compile.sh) applies ThinLTO, overflow checks, three
codegen units and the two control configurations. Supply new paths.

```sh
p=research/work-items/RE-001-foundation-peer-tracker
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B tests/test_foundation_peer_tracker_115.py -v
bash "$p/build.sh" work/peer-a
bash "$p/build.sh" work/peer-b
python3 -B "$p/verify.py" --builds work/peer-a work/peer-b
```

[offline.log](offline.log) records tool versions, lock hashes, build
summaries, export hashes and test output. Both builds passed the seven
shared Rust tests and six [peer tests](tests.rs). The latter exercise
the two exemptions, strict and stale boundaries, zero amounts, wrapping
budgets, signed conversion, NaN, saturation, repeated rejection and mutex
release after injected callback failures. The seven [Python tests](../../../tests/test_foundation_peer_tracker_115.py)
cover complete replay and corruption of references, instructions, extents,
dynamic targets, data and unwind records. Warnings originated in the
existing tracker harness and dependencies.

The timed work and writer bodies expose call boundaries only. The
[hash](../RE-002-node115-hashbrown-rate-hashes-link/) and
[growth routine](../RE-002-node115-hashbrown-rate-growth-link/) have
separate witnesses. This probe's hash body has 396 bytes versus 325
for 0x4e52940, so its code receives no credit. Other callees, complete
ELF linkage and live behavior remain outside the comparison. No
component gate change is requested. A next question is which shared
hasher build reproduces both the 325-byte specialization and this caller.
