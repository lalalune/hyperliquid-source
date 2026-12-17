# RE-008 #3928 staking submission and epoch publication

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 8008bb260815776d0cba93b49077582931d50f75. Which paired records allow
publication and which resources does the wrapper consume first?

## Reproduce

From repository root, Linux x86-64, tools and implementation hashes in
offline.log. MIT, existing Cargo locks. The sibling entry probe invokes
rustc --edition=2021 -O for the library and probe. Only Rust reconstruction
runs natively. Static interpretation uses the sibling consume fixtures.

    p=research/work-items/RE-001-node115-staking-reduction
    d=$p/i3928-profile-submit
    python3 "$d/check.py" | diff -u "$d/offline.log" -
    for c in staking-projection validator-epoch-ring staking; do
      cargo test --offline --locked --manifest-path src/node115-$c/Cargo.toml
    done
    make verify catalogue-check

## Evidence

Change types: non-ui
Test results: 15 projection, 8 epoch and 70 staking tests passed. make verify passed. catalogue-check reports stale shared README.md.
Proof of change: Previously 0x44d80c1 received a synthetic scalar. Now the caller traverses the wrapper and sees a result derived from 64 bytes.
Runtime logs: [Offline comparisons, exact instructions and controls](offline.log).

ELF VA 0x44d80c1 directly calls FDE [0x3f0e920,0x3f0eb08).
0x3f0e952 forwards the state pointers, epoch, prefixed bytes and flag
to 0x368b9d0 with a hidden return pointer. First word 0x8000000000000001
alone takes 0x3f0e966, skipping both cleanups. At either record offset
0 or 32, 0x8000000000000000 prepares two identical iterator ends and
a remaining count, clearing the count for a null root. Calls 0x3f0ea36
and 0x3f0eac6 repeat while the returned pointer is nonzero. Only the
first record's other nonzero values release a buffer via slot 0x64df4a0
with size shifted left five. RDX returns the epoch in both cases.
No direct active epoch write occurs in this wrapper.

## Implementation and comparison

src/node115-staking-projection/src/profiles/submit.rs supplies the
consume_profiles callback. The update and complete drain effects remain
interfaces. Static hooks supply paired synthetic records, return exhaustion
on first iterator call and observe release arguments. The Rust adapter
preserves the input epoch via the enclosing caller. No ABI claim.
The comparison checks the previous 451 and 560 results (profiles.rs
module declaration hash updated here), then combines 28 record pairs
with the large input and cycles the pairs through all 560 caller cases.
D, S, N and status/active follow profile-consume. B gives address/bytes,
T gives position/root/height/count. No observation masks. An initial
harness inserted rejected S before temporary D events. Recording the
actual preceding D prefix corrected the trace order. Inverting rejection,
changing the size shift and reversing second dispatch all break agreement.

## Results and limitations

588/588 matched, 246 submissions, 69 buffer releases, 107 first and 126
second drain requests, 209 notifications. Record reachability, inner state
writes, logging, allocator internals, unwind and raw compiler identity
remain open. No gate or placement requested. Next follow the two drain
helpers through nonempty trees and check actual release order.
