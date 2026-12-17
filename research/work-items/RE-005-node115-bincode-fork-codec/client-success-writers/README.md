# RE-005 | ClientBlocks success response and packed header time

Serialization fork, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base f0a50583e0e0d8d78f61596d4c1f927de64d8231.

## Evidence

Change types: non-ui
Proof of change: src/bincode-fork/src/enc.rs now writes the successful
GossipResponseRef branch and dispatches the reader's GossipResponse
directly. The new header, proof, block and client writers use the existing
certificate and attachment writers. Adding tests/client_success_writers.rs
on the base and running the dev test command with --test client_success_writers
gave the missing variant and trait diagnostics in before.log.
Test results: 76 passed in each locked offline profile.
Runtime logs: check.log includes exact versions, hashes, disassembly,
test output, a one-day mutation failure and independent reader results.
From the repository root run

    bash research/work-items/RE-005-node115-bincode-fork-codec/client-success-writers/check.sh

The script reads complete selected ELF VA FDEs via readelf -wf and
objdump -wd -Mintel, omitting misleading nearest-symbol labels. No
captured execution. At 5aaa810/5aaac40 two compact zero tags from
459e6c precede the count and 16-byte row loop. 5aaa9d9/5aaae09
reach 4fb65f0/4fb64c0. These pair the signature and header, proof
option, then mandatory attachment vector. The proof at 4e055d0
stores 0 or 1 and on Some calls 5829210 (signature and header)
then 5966a30 for a separate quorum. Sizing inlines the marker and
calls 58292c0 then 59668d0 on Some. See sibling client-parent-writers
and client-attachment-writers for those children.

5967060/5967290 write a fixed 20, compact count, fixed 32 per hash,
time, then parent. 4ecaba0/4ecacb0 arithmetic-shift the packed year
by 13 and extract bits 4..12 as ordinal. Nonpositive years use a
400-year shift and subtract 146097 days per cycle. The Rust equivalent
uses floor divisions of year minus one by 4, 100 and 400. The immediate
fff506c5 subtracts 719163 before multiplying by 86400 and adding the
second of day. 4ecac42..4ecac5a zigzags seconds into 5822910 and
4ecac73 passes unchanged nanoseconds to 5821f30.

## Results and limitations

diff.rs assembles bytes from independent compact lengths, explicit
zigzag and literal fields. All 292199 cases agree on emitted bytes,
size and node115-client-block-success timestamp, across two Gregorian
cycles around CE day zero plus five probes. Seven vector counts up
to 65536 also pass the separate reader. The integration fixture uses
two clients, a leap second, nonempty hashes, a timeout proof, distinct
terminal quorum and a binary attachment. Every shorter prefix fails
read and slice write. A single minimal row needs 214 budget units
including response tags. Corrupting the proof marker leaves the count
unread. The control shifts the epoch ordinal and detects changed bytes.

These are standard configuration results for admitted packed times and
wire-order votes. No map normalization, allocation, ABI, panic, binary
identity, masks, registration or gate change claimed. The separate
reader shares primitive dependencies. Next check metered reader state
across nonempty proof and attachment failures against that frontend.
