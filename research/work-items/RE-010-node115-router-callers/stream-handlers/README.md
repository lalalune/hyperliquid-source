# RE-010 #3924 stream clock and handler arguments

Action-dispatch, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision f72e6ceb2af886fa4989c3621895a8eee0c5e4ba.
Only static ELF analysis and owned offline Rust on synthetic records.

## Reproduce from repository root

~~~sh
p=research/work-items/RE-010-node115-router-callers/stream-handlers
python3 -B "$p/check.py" | diff - "$p/static.log"
python3 -B "$p/../verify.py" | diff - "$p/caller.log"
cargo +1.95.0 test --locked --offline --manifest-path src/action-dispatch/Cargo.toml --test stream_handlers --test handler_admission --test replies --test callers
sha256sum -c "$p/inputs.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Python 3.12.3, Capstone 5.0.7. check.py reads five actual FDEs and
writes 65 calendar cases. Static.log contains sizes, hashes and raw
instructions in ELF VA coordinates. Two changed table displacements
miss their required arm addresses. Parent replay reproduced 446 cases
and 19 detected corruptions at the existing caller boundaries.

## Observed handoff

Both stream sites pass exchange, original user and action to 0x2bda7c0.
Slot 18 at 0x609f48 selects two word loads (+8 and +16). After admission
the handler copies the original 20 bytes to rsp and calls 0x2c2cb40.
Slot 23 at 0x609f5c passes payload +8. The writer call at 0x2c14944
receives a key copied from r14 and a value with a 12-byte clock followed
by 21 bytes from overlapping loads. Each handler uses exchange +0x60
and +0x68. Expiry uses the same source with millisecond truncation.

## Implementation and limits

Previously append required an external route and converter even for
local successes. append_handled feeds each actual ActionView and original
key to Admission::handle, then uses the established success and static
error converters. Unconverted retains the raw typed result and flag.
The normal calendar projection round-trips packed dates through the
existing day-count crate. Python datetime supplies independent CE days.
Invalid or leap-second encodings have no projected Moment.

117 tests passed. The new stream test checks an expiry equality admission,
an expired clear with four units charged, an early deadline on the
context path, and the preceding increment's 0x11d payload on another
key. A second arm verifies original-key writes, all 21 payload bytes
and 999999 nanoseconds across 65 dates including century transitions.
The intentionally different supplied handler time must be replaced.

No native execution, two-build comparison, masks, relocation closure,
registration or milestone requested. The joined test is a source-level
comparison with static observations. The caller replay stops at the
router. Timing hooks, dynamic display, downstream continuations and
wrapped preflight remain separate. Next bind the wrapped preflight
success path to the same admission state.

After rebase onto 202c6d6cc9cd5aa94214e39f89cde121ed4cfc26 the same
117 tests passed with the updated consensus dependency. The lockfile
hash and Rust log here reflect that replay. The parent input snapshot
retains the earlier callers.rs hash. Current inputs are listed here.

## Filled replies through the stream carrier

At 1b28e22b6 the combined #3924 sources failed with E0277 at
`callers.rs:177`. The updated success payload contains two f64 fields
per fill. Commit 511b5187a6 restored the build by retaining only partial
equality for StreamReply. This replay checks that integration.
The [offline replay](filled.log) preserves the failure and passing tests.
All 80 [quantity cases](../../RE-010-node115-order-cancel-replies/quantity-vectors.tsv)
from 0x44a61d0 pass through a typed stream success and the existing JSON
writer. Both NaN signs produce the text NaN and compare unequal to a
second copy. The equality rule belongs to Rust. The target observation
is the wire text. This test constructs the reply directly and makes no
claim about constructing fills from live orders or matching caller bytes.
The two static replays still reproduce static.log and caller.log exactly.
The earlier inputs and Rust run are preserved in inputs-before-filled.sha256
and rust.log. The four test targets above now pass 120 tests.
