# RE-005 #3917 bridge withdrawal envelope and error dispatch

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 3f74abfcfdd2a19a2459bba54060124519884006.

## Reproduce

Run `bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-envelope-dispatch/run.sh`
from repository root. See offline.log for versions, options, inputs,
FDE hashes, selected bytes and resolved relocation slots. Checkout prefixes
and trailing whitespace removed. Only independent Rust runs on fixtures.

## Evidence

Change types: non-ui
Test results: 19 debug and 19 release tests passed. Each opt level matched 2,013,144 bytes across 6,252 fixtures. Replayed sibling withdrawal-conversion-split/run.sh with 5,046 matches per level.
Proof of change: src/node115-bridge-request-abi/src/tracker.rs now produces the previously supplied conversion image from the earlier domain and structure results. The probe passes it through process_converted_withdrawal into both reply paths.
Runtime logs: [offline.log](offline.log)

ELF VA 0x44d734e calls the FDE at 0x46e1cb0. At 0x46e1d9d the
first helper supplies 32 bytes saved at stack+0x250. The second
call at 0x46e1dea resolves to 0x14ceb60, whose early error stores
place 24 bytes at +8 and one at +0 as a tag. On the non-one branch
0x46e1e83 copies +1..32 to stack+0x130. Three pointer/length pairs
at 0x46e1e9d..0x46e1ede select the two bytes at 0x7d9e60, the
first result and this second payload in order. The call to 0x44e5db0
is interpreted as concatenation from that slice list and the subsequent
single buffer use. The probe checks the resulting 66 bytes before an
opaque digest step. See RE-005-node115-action-signing for domain context.

On tag one, 0x46e1e37..0x46e1e6f selects index five for nonnegative
first words and clears the sign bit otherwise. replay.py follows signed
relative offsets at 0x7d8234, then reads lengths and RIP-relative data
from the first five arms. They converge on a reserve and copy. The sixth
at 0x46e20ff takes the saved error by reference for formatting. Both
paths deliver a three-word image at +8 and tag one at 0x46e20e7.

## Comparison and limits

Twelve baselines cover success, signed selectors 0..7, zero, maximum
signed and all ones. Flip every bit in both initialized inputs separately.
The stream compares the envelope, formatted input, fixed text, validity,
conversion image, downstream recovery word and full caller output.
Rotating the table, swapping fields or changing fallback each fails.
Out-of-range selectors are excluded with None by the Rust projection.
No native rejection behavior inferred. Zero padding, XOR digest and
message-derived ownership tokens are fixture conventions. No native
formatting, allocation, hashing, signing, cleanup or reachability proof.
No masks, compiled identity, registration or gate requested. Next trace
0x14cec0c through the struct helper success path and validate its word order.
