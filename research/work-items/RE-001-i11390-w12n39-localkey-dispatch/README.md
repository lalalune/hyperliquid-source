# RE-001 / #11390 / #3929: LocalKey dispatch at 0x4f0a400

Component: foundation, Rust std thread-local wrapper with an inlined Rayon
job-dispatch closure. Worker 39, round 12. Only this new packet is changed.
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base snapshot and exact tools are in `tools.json`; selection is in
`selection.json`. The previous spawn target 0x4e391b0 and reserved 0x3eca790
were excluded. The selected complete FDE has no overlapping registered window
on this snapshot. Existing mentions are leads/censuses, not recovered bodies.

## Result and scope

Partial recovery, **not equivalence**. The independently authored MIT Rust
wrapper builds to 292 bytes, versus the complete 334-byte target. The full
mismatch is retained in `comparison.json` and `disassembly.txt`: no trimming,
padding, placement, normalization or transplanted instructions. No numerical
coverage credit, component gate, shared registry or progress change is requested.

The source recovers the wrapper's TLS failure boundary, stack job layout,
publication fence, counter update, wake decision, wait, and result handling.
Its real dependency boundary is declared as unresolved Rust extern functions
for the observed helpers. This is a relocatable function candidate, not a
linked node component or an invented Cargo graph. The job callback remains
external; its application semantics are not claimed. The test-only helper
implementations are deterministic fixtures and are never linked into the
candidate object.

## Binary observations

All addresses below are ELF virtual addresses. `records.json` preserves the
full body, FDE/CIE offsets, complete decoded instruction list, panic location,
RELATIVE slots, and FDE/body hashes for every selected direct/helper target.
The no-argument replay reparses them from the fully authenticated artifact.

* FDE `[0x4f0a400, 0x4f0a54e)` covers the normal return and cleanup tail.
  It has complete instruction decoding, internal branches, one return at
  0x4f0a4f0, and the cleanup call at 0x4f0a53b. These support treating the
  FDE as the bounded wrapper; no executable-section-only boundary inference.
* At 0x4f0a414 the function calls the resolver stored at the input key with
  a null argument. Null return reaches the panic at 0x4f0a51e. The location
  object at 0x649f858 resolves through `.rela.dyn` to Rust compiler commit
  `59807616e1fa2540724bfbac14d7976d7e4a3860`, `std/src/thread/local.rs:479:25`.
  This is evidence of the std access boundary, not ownership of the closure.
* Stack job fields are latch at +0, operation at +8, result tag at +16,
  returned byte at +17, and panic payload words at +24/+32. The empty tag
  is 0, success is 1, and panic payload is 2. The callback address
  0x5661470 is passed to the queue helper; it is **not** directly called here.
* The two queue words at registry +0/+0x80 are sampled before insertion.
  The `lock or` at 0x4f0a460 is a publication fence. The compare/exchange
  loop sets bit 32 in the word at +0x170. The low 16 bits and next 16 bits
  are compared unsigned; high < low reaches subtraction-overflow panic.
* Wake is skipped when low == 0, or when queue XOR < 2 and high != low.
  Otherwise the helper receives registry +0x158 and count 1. Wait follows
  this decision. Empty result panics, tag 2 resumes the saved unwind,
  and tag 1 returns the byte. Cleanup at 0x4f34df0 conditionally destroys
  the panic payload. That cleanup and the callback are separately bounded
  and hashed but not source-rebuilt here.

`callee-records.json` freezes only eight relevant registered records and their
exact compiled source spans, not a whole registry or crate. Replay checks each
span hash and equality with its freshly extracted #115 FDE. The named identities
come from these existing source-backed records; this packet does not rebuild
the helpers. They are not inferred from nearest-symbol objdump annotations.

| Site/slot | Resolved target | Validated identity |
| --- | --- | --- |
| direct 0x4f0a447 | 0x5bbfe20 | Crossbeam Injector::push |
| 0x64e6cc0 | 0x5bc0b40 | Rayon LockLatch::wait_and_reset |
| 0x64e6ca8 | 0x5bc0d90 | Rayon Sleep::wake_any_threads body; alias ambiguity retained |
| 0x64e6ca0 | 0x5bbebc0 | Rayon resume_unwinding |
| 0x64df730 | 0x1680e60 | core::panicking::panic |
| 0x64e09a8 | 0x5c9d1c0 | std TLS access-failure panic helper |
| 0x64df848 | 0x1681e40 | core subtraction-overflow panic |
| 0x64df4c0 | 0x1680cab | core::panicking::panic_in_cleanup |

The `_Unwind_Resume@plt` call at 0x4f0a543 is recorded in the complete
instructions. Its stub and JUMP_SLOT identity are preserved in `unwind-import.txt`. It is a
named dynamic-import boundary, not a reconstructed callee. Resolver identity depends on the input key and is not fixed by this
function. The callback's FDE is validated without assigning an application name.

## Inferences and assumptions

The LocalKey wrapper inlines Rayon's cold registry injection path. Local,
licensed rayon-core 1.12.1 `registry.rs` and `sleep/mod.rs` corroborate the
queue, latch and counter roles; exact inspected line ranges and hashes are in
`references.json`. This supports a structural interpretation, not an assertion
that this precise source version generated the target. No code was copied
from those files. Original identifiers, generic types and caller identity
remain unresolved. Independent Rust uses an explicit layout view, not a claim
that this is the original Registry definition. Queue words are assumed to be
read under the real helper's valid concurrency contract; tests are sequential.

The candidate substitutes panic-site extern boundaries for original static
location arguments and uses std's resume_unwind boundary for Rayon's wrapper.
It preserves a typed panic payload and Rust cleanup but does not reproduce
original helper linkage, allocator ABI, unwind tables or diagnostic data.
The source's atomic ordering is inferred from x86 instructions and licensed
Rayon context; x86 bytes alone cannot distinguish all Rust memory orderings.
No concurrency equivalence, callback semantics or target runtime behavior is
claimed. Rust enum inputs are restricted to valid Empty/Value/Panic states;
this candidate does not define behavior for corrupted in-memory enum tags. The candidate's generated relocation list is retained unmodified.

## Replay and validation

From repository root, with installed Rust 1.95.0, Python, pyelftools and
Capstone (versions in `tools.json`):

```sh
p=research/work-items/RE-001-i11390-w12n39-localkey-dispatch
python3 -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --check
```

No required arguments, network, historical Git objects, cargo downloads or
captured executable runs. The replay needs only this packet and the target at
`artifacts/node/115/hl-node`. Builds use temporary directories removed on exit.
It compiles with `rustc +1.95.0 --edition=2021 --crate-type lib --emit=obj
-C opt-level=3 -C overflow-checks=yes -C panic=unwind` and remaps the packet
path. Separate `rustc --test` builds execute only independently authored tests.

`offline.log` records six passing tests: exact observed offsets/tags; zero,
maximum and boundary counter/wake cases; event-bit publication and both wake
paths; absent TLS; invalid counter order; empty result and unwind propagation.
Assertions tie boundary expectations to the decoded branches above. Five
changed-record controls reject body, extent, callee, location and digest
corruptions. A source mutation changing the XOR threshold from 2 to 1 is
compiled and rejected by the boundary tests. These are static-evidence and
candidate tests, not differential execution against the captured node.

The first local layout test detected a counters offset of 0x168 instead of
observed 0x170; the independent struct padding was corrected and all tests
rerun. This failed development check was not target evidence.

`path-replay.log` records two isolated absolute-path replays containing only
this packet and a read-only-use hardlink to the target. `reproduce.log` records
`make reproduce`. `validation.log` records repository validation. Doctor, verify and reproduce
passed. The broad `make test` run was explicitly interrupted during file
162/3221 and is **incomplete**, not a pass. Before interruption it reported
missing `work/index/node-115-fde.tsv` in two closure tests and an ABCI relocation
component-record mismatch. Complete captured output is gzip-compressed and base64-encoded without
omission in `broad-tests.log.gz.base64.txt`. `make catalogue-check` failed on stale
`research/catalogue/byte-coverage.json`. These shared-state/prerequisite issues
were left unchanged under packet-only authorization. No existing
evidence was edited. `MANIFEST.sha256` pins every durable packet file except
itself.

Next question: reconstruct the callback at 0x5661470 and use its actual generic
signature to replace the opaque operation view, then resolve the candidate's
helper/data relocations and unequal extent. Until then, whole-function identity
and behavior acceptance remain open.
