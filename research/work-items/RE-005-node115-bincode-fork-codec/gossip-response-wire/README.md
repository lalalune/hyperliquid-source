# RE-005 | GossipRpcResponse prefix with shared reader state

Serialization fork, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base d1df1e339f50fc66457ea48bebcaeac20421617f.

## Evidence

Change types: non-ui
Proof of change: src/bincode-fork/src/de.rs previously entered the
nested Result directly. GossipResponseWire now dispatches all three
wire tags through the same DecoderImpl. Addresses are wire rows at
vector return, before set construction. Status preserves both typed
Option failures and scalar order.
Test results: 48 tests per profile including response_wire.rs.
Runtime logs: static.log and check.log, offline Rust only.

## Observations and boundaries

Rechecked the response composition, address-vector and scalar-record
RE-005 packets. static.log contains five full ELF VA FDE disassemblies.
At 0x5aac7ec zero selects client-result-wire. At 0x5aac7f5 one takes
0x5aac901 to 0x4de6210, which supplies 0x5aaa460 to 0x58251a0.
The latter reserves 24 per row, refunds before 0x58252cc and propagates
failure. The element checks tag zero, consumes four uncharged bytes
at 0x5aaa528..0x5aaa533 and charges one before the boolean. Its final
call 0x5aaa58f targets the usize diagnostic reader 0x5821340. One row
therefore requires limit 36 even though final charge is 25. Limit 35
refuses after count. The wrapper continues with sorting and compaction
after the vector (0x4de6251 onward), excluded from this wire API.

Tag two reaches the optional status. Diagnostic references 0x917481
and 0x9173df identify GossipStatus and Round, lengths 52 and 50.
0x5aabd39/58/78/98 each call 0x5821250 before the inner marker.
The fifth call at 0x5aabe33 occurs only for inner one. Outer values
above two select 0x93c571 with bounds at 0x456bb0.

## Reproduce from repository root

    p=research/work-items/RE-005-node115-bincode-fork-codec
    bash "$p/gossip-response-wire/static.sh"
    bash "$p/gossip-response-wire/check.sh"
    bash "$p/client-result-wire/compare.sh"

Versions and offline locked build options in logs and scripts.
Against the composed reader, all 2,115,792 cases agree on outcome
class, charge, suffix, server fields, client count, addresses and
status where applicable. Initial charge 10, every prefix, 84 limits.
Decreasing the fork limit by one leaves marker 251 unread at limit 14.
The prior Result replay passes 1,130,239 cases. These comparisons share
primitive dependencies and exclude allocation failure, full error
payloads, nonstandard configurations, ABI and machine identity.
No masks, placement or gate requested. Next verify the set handoff
against the separately studied RE-012 wrapper.
