# RE-005 #3912 · Proposal quorum result buffer on #115

Worker part-action-wire-06, action-wire. Linux x86-64 node #115
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf plus this change.
Boat could not fast-forward because Git reported missing history. The codec
tree on that base matched origin/main b7afab26968638c5f50e58fd5f8796fe725a398a.
Neither coverage catalogue listed 0x2459ba0, 0x245a590, 0x2d57390 or 0x241d410
as window starts. Only the first is compared here.

## Scope and evidence

The dependency-free crate's lib.rs handles names, tags and field writes.
proposal.rs composes seven fields, calendar text and vote containers.
proposal_tests.rs and lib.rs tests use offline fixtures. The earlier
RE-005-node115-action-named-wire/proposal-quorum packet observed result
words, but the typed Rust error callback discarded that representation.
write_quorum_status now models reuse of one caller buffer. It shares the
key path with the existing typed writer. The standalone proof/quorum.rs
driver uses the actual ProposalValue unsigned implementation for successes.
No external Cargo dependencies or captured code execution.

Observed from ELF unwind records and disassembly in offline.log, the
proposal caller loads +0x50 into RDX, calls 0x2459ba0 at 0x241d611 and checks
the first stack word. All 65 instructions in [0x2459ba0,0x2459c93) are
reachable by direct CFG traversal including both cold reserve paths.
The mode byte at +27 controls a6 followed by quorum. After 0x25e9f10,
a first word of two skips both payload stores and selects 2^63 + 4.
Otherwise both words are copied to +8 and +16 and the tag is 2^63.
Names and role of the fields are inferred from the wire and caller.

The repository RE-015 static evaluator models reserve and interprets the
unsigned writer on success. For each mode byte it injects helper results
with tags 0, 1, 3 and u64::MAX, each followed by a real success path,
reusing the status while resetting the byte sink. Synthetic errors test
the wrapper only. Their reachability in production is unknown. Rust and
target agree on 2,048 records (80,840 bytes including length framing).
Changing the cmp immediate at 0x2459c09 from 2 to 3 in the evaluator
changes the status alone for the selected wire. No artifact is modified.

## Compiler comparison and limits

The unlinked object probe instantiates the same Rust function with an
opaque unsigned writer. Its layout models the Vec prefix and mode offset.
Only the Vec is passed by reference to the unresolved symbol. No claim
is made about a complete serializer ABI. The verifier uses the three
PLT32 relocations at +0x5e, +0xa9 and +0xdc and checks the call targets
and symbol roles. No other bytes are adjusted. Both raw bodies are logged.
After relocation 242/243 bytes agree. At +0x6e Rust emits ce (OR)
versus c6 (ADD) in the instruction at 0x2459c0c. Both set bit 2 of
the high-bit-only constant. No flags are consumed before the stack
adjustment. This remains one unmatched body, zero registerable windows.
The helper implementations, allocation, whole ELF and gates remain open.

## Evidence

- Change types: non-ui
- Test results: make doctor and make verify passed on base. Rust 1.95.0, 16 tests passed. Commands below.
- Proof of change: the regression exercises stale error words after success, previously unavailable through the typed API.
- Runtime logs: offline.log and tests.log (checkout prefix removed). Static offline only.

Run from the repository root with Python 3, Capstone and pyelftools.

```sh
p=research/work-items/RE-005-node115-part-action-wire-06-proof
cargo +1.95.0 test --locked --offline -j2 --manifest-path src/node115-governance-codec/Cargo.toml --target-dir work/aw6-test
python3 "$p/verify.py" >work/aw6-replay
cmp work/aw6-replay "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
