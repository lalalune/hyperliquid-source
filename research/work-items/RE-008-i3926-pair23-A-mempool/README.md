# RE-008 · #3926 · Broadcaster checks and the post-commit batch filter

**Target** is Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The component is consensus. The question is which transactions may be proposed
after a commit consumes a broadcaster's nonce. All addresses are ELF virtual
addresses, with exclusive ends.

The source and comparison reference is
`235301406f18926c24928a38a6b54c74c360257e`. The upstream 412-step corpus
includes the ring-to-tree trace J. Its form markers and backing-handle
reset are preserved. The additional policy trace here has R-prefixed
steps to keep them distinct from J. [Source hashes](sources.txt) identify the before and after files
and the offline readers. No captured executable, chain, network or signing
operation was run.

## Evidence

Change types: non-ui

Proof of change: the earlier [two-set analysis](../RE-001-node115-mempool-two-set-admission/README.md)
identified the helper. The [consensus inventory](../RE-008-node115-consensus-owned-inventory/candidates.tsv)
lists it as caller-only. This packet compiles a complete matching layout
witness, implements the second set in the consensus crate, and follows
previously unobserved **nonempty** results of the collector at `0x23669d0`
through map insertion and the two subsequent retention passes.

The three decoded calls at `0x2e1ad86` (add transaction), `0x2e081f9`
(vote) and `0x2dd447c` (post-commit filter) load the same slot
`0x64e8688`. Its RELATIVE addend is `0x57bbfd0`. The
[original disassembly](../RE-001-node115-mempool-two-set-admission/admission.gnu.txt)
shows the following ordered checks.

* At `0x57bbfe1` byte zero at policy +0x38 enables a nonempty fast path.
  Every 0x168-byte row must have low dword 0xdc at +0x10 and a matching
  qword at +0x38. The policy starts at state +0x300.
* At `0x57bc03d` the first set accepts any member, even with no actions.
  The second set at policy +0x18 requires both membership and a nonempty
  list. At `0x57bc1dc` the adjusted kind is the qword at row +0x10 minus
  0x86, with underflow mapped to 0x14. The dword range check accepts adjusted
  0x56 or 0x57. The full-width 0x3c comparison additionally requires byte 2
  at row +0x18. The test exercises all 256 subtype bytes. Inputs with high
  bits set only test instruction widths. They do not establish decoder reachability.
* Success writes tag 46 alone. Failure writes 38, the 20-byte broadcaster
  and the 32-byte transaction hash. The interpreter checks all 72 output
  bytes including the untouched canaries and the returned buffer address.

After processing committed hashes, `0x2e1f9b0` passes the nonce FIFO
and policy to the collector at `0x2e1fac7`. At `0x2366a69` and
`0x2366c8d`, `0x2dd4310` tests the committed (broadcaster, nonce)
map before the policy. A nonce hit returns error 39 at `0x2dd44cd`.
Other entries use the helper. The collector skips successes (46).
For each error, `0x2e1fbe9` removes the first-map row. The 72-byte
value follows its 16-byte arrival prefix. The target obtains a fallback
entry at `0x2e1fc5a` and calls
[Entry::or_insert](../RE-001-i3906-foundation-l1map-entry-wave1/README.md)
at `0x2e1fcae`. Retention at `0x2e1fdca` then keeps only fallback
hashes carried by pending blocks. On this trace the ring insertion
`0x24bb6e0` is reached.

[Trace R](trace.tsv) reuses the first 19 steps of
[trace I](../RE-008-node115-consensus-multistep-trace/README.md)
with a changed third block and four additional steps. R00 gives q only
secondary membership and disables the fast path. I07 refuses q's empty
list, I08 accepts q's 0xdc and I15 votes for the block carrying it. R01
seeds four first-map batches. R02 supplies one fallback batch. At R03
the commit consumes four transactions in two blocks, 730 bytes. It leaves
t9 in the first map. t5 collides with t1's p/1 nonce. t8 and t7 have
disallowed action lists. Block b3 keeps t5 and t8 in fallback. The drop
order is t7 then t0. This distinguishes removal, reclassification and
retention.

## Implementation and comparison

The crate changes are in `src/node115-consensus/src/voting.rs`,
`voting/add_tx.rs` and `voting/commit_step.rs`. The logical model retains
the result of the list test in `BatchMeta`, recomputing address membership
at each check. `TxAction.subtype`, `BatchMeta.secondary_eligible` and
`HotStuffVoteState.restricted_broadcasters` are new fields. The existing
trace runner also checks this packet. Fixture constructors for registration
and size statistics supply the new field.

The separate [layout witness](admission.rs) uses Rust BTreeSet, Vec, a
niche-encoded action enum and a Result with a 46-variant error layout.
Only the fields read and the discriminants in this function are supported
by the comparison. Unread payloads and unused variant names are layout
hypotheses. An earlier 636-byte candidate using sequential early returns
for both sets matched 600 bytes, with 28 differences outside relocations.
Short-circuiting both set conditions in one expression yielded the current
match. No object bytes are edited or transplanted into the Rust source.

Two fresh Linux x86-64 rustc 1.95.0 object builds gave the same object
hash. The full STT_FUNC covers the 636-byte `0x57bbfd0..0x57bc24c`
FDE. Of one selected body, zero raw-equal, one relocation-qualified,
zero unmatched. **630/636 raw and 628/628 outside RELA**. Only two
four-byte GOTPCREL fields, offsets 0x84 and 0x142 with addend -4, are
excluded. Both refer to the undefined dynamic import memcmp at GLOB_DAT
`0x64dfb50`. Evaluating slot + addend − field VA yields 636/636.
[Unmodified object bytes](rebuilt.hex) and [comparison](comparison.json)
include the six raw differences, exact relocations and three call sites.
The logical crate code has a different representation from this witness.

Test results: 594/594 [policy vectors](admission.tsv), all 23 trace
steps, the previous 412-step corpus, and focused regression tests passed.
There were 33 passing integration tests and two add_tx unit tests.
The linked comparison detected all 636 single-byte target changes and
an incorrect import slot. Three instruction-operand controls changed
4, 7 and 11 policy rows. Two more controls changed the final batch map
at R03. These controls operate on interpreter input in memory.
In the isolated Rust copy, removing the restricted-set disjunction failed
at I08. Omitting reclassification failed at R03. Restoring both passed.

Runtime logs: [offline.log](offline.log) contains comparison output,
interpreter results and Rust test logs. Cargo emitted existing vendored
secp256k1 C initializer and cfg warnings, omitted from the test excerpts.

## Reproduce

From the repository root on Darwin arm64 with rustc/cargo 1.95.0,
x86_64-unknown-linux-gnu standard library, Python 3.12.14, Capstone
5.0.7 and pyelftools 0.33. The object is only read. Rust tests run on
the host. No Cargo dependency or manifest changed.

```sh
p=research/work-items/RE-008-i3926-pair23-A-mempool
python3 -B "$p/compare.py"
python3 -B "$p/trace.py"
export CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$PWD/work/i3926-broadcaster-build"
cargo +1.95.0 test --manifest-path src/node115-consensus/Cargo.toml --offline --locked --test multistep_trace --test broadcaster_policy --test size_stats --test register_batches --test vote_batches --test commit_batches
cargo +1.95.0 test --manifest-path src/node115-consensus/Cargo.toml --offline --locked --lib voting::add_tx
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

## Results and limitations

The Python interpreter reuses trace I's stubs for decoding, signing,
allocation, memory primitives, the clock, proposer, stake checks, events
and other side effects. Only memcmp is needed by the direct policy vectors.
The trace compares the original harness's projected fields and effects,
excluding allocator frees. Reaching an FDE does not compare its full body.
The Rust state still shares a single metadata projection per hash and
requires arrival times on first-map records during commit. The trace
uses distinct inserted keys and ring maps. Occupied fallback insertion,
tree transitions and real policy population need additional traces.
Action weights for adjusted kinds 24, 52 and 68 remain outside the crate's
model. The imported memcmp implementation, global linkage, CFI, the full
callers, authenticated traces, durable restart and runtime integration
remain open. No gate change or issue closure is requested. The next check
is an occupied fallback entry with a separately retained backing Arc.
