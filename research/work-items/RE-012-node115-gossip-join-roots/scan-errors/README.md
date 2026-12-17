# RE-012 #3927 · When does checkpoint lookup restore absent gossip roots?

Node runtime and gossip, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `bfc7ffdc002fb457317b8d2f1e527c62c77ada43`. Linked ELF VAs
in hex. Subtract 1000 for .text and .plt file offsets. Read-only static
analysis of the capture.

## Evidence

The [join trace](../README.md) left the entry to H+3 open. H is 1 shifted
left 63 bits. **All four ordinary scan failures produce H** on normal
cleanup. None returns a separate error to this join caller. This includes
an open error even when the outer directory predicate succeeded.

[Raw instructions, relocations and routes](offline.log) cover the inline
selector at 25d3f20. The [storage scan](../../RE-009-node115-checkpoint-scan-errors/README.md)
and [directory admission](../../RE-012-node115-startup-directory-admission/README.md)
supply the names for the observed tags and predicates.

| Observed condition | Path to the common error exit |
| --- | --- |
| Outer directory predicate false | 25d3f9d to 25d400e, diagnostic 433a07, constructor 25d406a |
| Open failure | Slot 64e0968 resolves to 1501290. Opener tag 2 at 15012b4 selects 14cc980, payload +8 and tag 1. At 25d3fb7 R15 receives the payload and 25d3fc1 jumps straight to 25d4072 |
| No numeric paths | Zero length at stack+a0 after 25d410d selects 25d47a2, diagnostic 435937, constructor 25d4803, output pointer restored at 25d4a57 |
| No complete rows | Zero accepted count at stack+70 at 25d4585 selects 25d45d0, diagnostic 436987, constructor 25d465a. R12 becomes H at 25d46d7 and survives cleanup. Equality at 25d495f falls through to restore the output pointer at 25d496c |

At 25d408f even the slow initialization path rejoins 25d409d. The selector
writes H through R14 at 25d40a7 **before** calling the first table slot of
the error in R15. Only a returning drop reaches the ordinary epilogue.
Per-entry failures can leave other candidates usable. For example numeric
overflow skips to 25d4230 and two false marker checks append a rejected
reference at 25d44eb then continue. See the directory packet for iterator
errors and metadata filtering.

Accepted rows have stride 32 and height at +24. The saved RDX request
is compared at 25d49cf. A matching row with non-H first word transfers
its remaining fields at 25d4a8d. Exhaustion loads H at 25d4a72 and uses
the ordinary row store at 25d4aa7 without the error drop. H is a niche in
the first word, so height 2^63 is still selectable.

### Join caller and startup effect

Parent 2b41c4a clears child +f8a (child base +58). Dispatch index zero at
603fc4 reaches 2adce92. A false file predicate or reader low bit set
(after dropping the reader error) already reaches 2add148 without scanning.
Otherwise 2add0e5 takes the decoded object's +28 height and 2add106
calls the selector with output at stack+20. Non-H goes to 2add8e6 and
the builder through 64e73a0 at 2add95b. H releases temporaries, calls
2a9ff60 and joins 2add148. At 2add160..175 the caller forms H+3 and
clears +f89. It writes H+3 at output +0 and +10 and returns via 2adfcfd.

2b41c68 checks for pending H+4. The ready dispatch XORs H from the
negative word. Table 604a1c index 3 reaches 2b421e6, restoring H as
the roots word. The parent trace follows that word into 5644feb. NEG
overflows for H, so JNO falls through to the override_gossip_config.json
file check at 5645036 if allocation succeeds. This differs from the upgrade
arm that skips startup. No configuration file was read by the probe.

### Exceptional control flow

* A nonempty listing with null tree pointer (25d3fee) and a null allocation
  on the nonempty path copy (25d446e) call through 64df830 and 64df498
  respectively. Both reach UD2 at 25d4be4 if those handlers return.
* The LSDA at 228560 routes unwinds at both calls and eight sampled
  scan helpers to cleanup then _Unwind_Resume at 25d4ca0. Even the
  initialization unwind at 25d4b76 drops the error before resuming.
  The ordinary error drop at 25d40b0 has no local landing pad.
  Nested cleanup failures at 25d4bef and 25d4c7b instead select action 1
  and calls via 64df4c0 referencing “panic in a destructor during cleanup”.
* Join LSDA 25e344 routes selector and builder unwinds to 2ade89b and
  2ade86b respectively. Both cleanup paths set the word at +f89 to 200
  and resume at 2ade9f3 or 2adea10. Neither returns H+3. Actual panic
  policy and process termination inside indirect handlers remain open.

## Reproduce

From the repository root with GNU binutils 2.42, Python 3.12.3 and Rust
1.95.0 on Linux x86-64, after `make index fde-index`:

```bash
set -eo pipefail
d=research/work-items/RE-012-node115-gossip-join-roots/scan-errors
python3 -B "$d/probe.py" | diff -u "$d/offline.log" -
bash "$d/test.sh" | diff -u "$d/tests.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The probe rejects optimized Python. It decodes both full indexed FDE
ranges, prints selected bytes and follows direct branches to the indicated
stops, visiting loops once. Calls are assumed to return with callee-saved
registers intact except for the identified resume boundary. The R12 equality
above constrains one branch. Twelve branch cases reject reversed conditions.
FDEs describe unwind ranges. No whole-function identity or masks claimed.

## Implementation and limits

Before this trace the local join consequence of a listing error was
unverified. The existing locked Rust crate node115-checkpoint-discovery
already implements this lookup as find_checkpoint. A second runtime
selector would duplicate it. [Independent offline results](tests.log)
exercise all four failures and exact selection on synthetic directories.
The test child alone limits descriptors to force EMFILE on a known hit,
checks that candidates still propagates it and verifies recovery.
This tests reconstructed Rust only. No target execution, integrated
restore, progress gate or parent evidence change. Next trace H+3 in
the separate wrapper caller at 2af4797 before sharing join policy there.
