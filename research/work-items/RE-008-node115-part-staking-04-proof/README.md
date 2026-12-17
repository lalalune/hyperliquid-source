# RE-008 #3928 staking projection, worker part-staking-04

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf. Boat sync failed
on missing Git ancestors. The crate tree 299b4a953db68e11b4f43104933f7376b2c6badd
also matches local origin/main b7afab26968638c5f50e58fd5f8796fe725a398a.
Its catalogue has no windows starting at 368b9d0, 4352850, 368a570 or
3dd9f10. No inferred seed records. No new registerable body.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on base. From repository root run

    p=research/work-items/RE-008-node115-part-staking-04-proof
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 "$p/check.py" | diff -u "$p/offline.log" -
    cargo +1.95.0 test -j2 --locked --offline --manifest-path src/node115-staking-projection/Cargo.toml --test pending_heads

Proof of change: the last command with just the new test on base failed
at capacity=head=len=1. The patched traversal passes 816 nonempty
cases (408 newly supported), 144 empty cases and 32 rejected headers.
The verifier also runs the whole crate, 16 tests passing.

Runtime logs: [base failure excerpt](before.log), [static comparison and Cargo results](offline.log).
Python 3.12, pyelftools 0.32, Capstone 5 x86-64 Intel syntax.
No captured execution, byte masks or claim of compiler identity.

## Observations in ELF virtual addresses

The verifier reads actual .eh_frame records using the indexed FDE pointers,
decodes both extents and checks direct jump destinations against instruction
boundaries. At 0x368bf36 the ring path reaches 0x368bf61. For nonzero
length CMP/CMOVAE/SUB at 0x368bf73 selects head minus capacity when
head >= capacity. JA at 0x368bf8e splits on length exceeding remaining
space. LEA and SHL scale by 48. The call at 0x368c01e reaches 0x4352850
before the unsigned comparison against 2199. At 0x435295b the inner ring
path reaches 0x4352990 and repeats that adjustment at 0x435299d with
64-byte elements. Ring and tree searches call 0x4552770 and 0x35bd570.

## Interpretation and limits

Following RE-001-node115-staking-reduction/i3928-profile-count, interpret
these as epoch and pair rows in pending_votes. The no_std crate uses
core and alloc without external Cargo dependencies. This edit affects
Rows::visit in profiles/vote/store/count.rs only. Profile construction,
insertion, consumption, draining, owned submission, acquisition and weighted
quorum are separate paths. Epoch lookup in allows_member and voter search
retain their own bounds. No extension to tree nodes or jailing.

For capacities 1 through 8 and heads below twice capacity the decoded
nonempty split arithmetic and Rust resolver trace independently check
the same ordered physical slots. The test varies each level separately,
using singleton voter sets to expose visits and counts. Replacing each
CMOVAE with CMOVB in memory separately produces an invalid subtraction
at head zero. An initial verifier draft confused the caller's RSI
selection with RDI remaining space and failed its operand check. The
corrected check tracks RDI in both paths. This is a static arithmetic
model, with no proof that producers emit elevated heads. Empty traversal
and malformed header rejection are Rust controls. No fault equivalence,
whole CFG reachability, dependency identity or gate claimed. Next trace
the writer of the epoch head to constrain reachable states.
