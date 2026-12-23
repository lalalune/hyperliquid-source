# RE-005 #3917 bridge withdrawal error arguments

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 7f21f18d2f99514a8d8d5c84635931ecb883bada. Independent MIT Rust
in src/node115-bridge-request-mutation/lib.rs and tests/diagnostics.rs.

## Reproduce

From repository root with the pinned ELF, Python and Capstone, GNU readelf
and Rust versions in trace.log and tests.log, run
`bash research/work-items/RE-005-node115-bridge-request-mutation/request-error-format/check.sh`.
This compares the static extraction with trace.log and runs the crate's
locked offline tests in both profiles, formatting and strict Clippy. The log
replaces the checkout path with <repo>. No target execution or emulation.

## Evidence

Original ELF VAs. The parent mutation packet establishes the occupied case
and RE-011-i3917-bridge-locations identifies both call sites. The new link is
from that occupied result to the actual string selected by its formatter.
trace.log retains eight readelf FDE records, selected instruction bytes,
relative relocation addends and data. Only the selected paths were decoded.

* At 0x3689173 the helper selects AX=0x9e on occupancy and branches to
  0x368933d. At 0x44d8448 the wrapper compares the returned word to 0x1a2.
  A mismatch copies 112 bytes and passes the copy and vtable 0x648c5f8
  to the unwrap call via slot 0x64df6a0. The message is 43 bytes at 0x7d3212.
* 0x1680c30 pairs the erased value and table with 0x1687260, which dispatches
  via +24. Slot 0x648c610 resolves to 0x46ef6d0. Its formatting argument uses
  0x46dd810, which dereferences once and jumps via 0x64e28a0 to 0x46ef710.
  The u16 selects a signed rel32 relative to 0x7d8c1c. Row 158 reaches
  0x46f2e94, passing 38 bytes at 0x7dcb96 to the writer via +24 without
  reading any error payload. The literal is “Signature tracker value already exists”.
* Only success reaches subtraction. Borrow at 0x44d845e selects the 30-byte
  “bridge2 withdrawal balance bug” at 0x7d30e2 via 0x1680bd0. Location
  records 0x648c418 and 0x648c430 resolve to l1/src/bridge2.rs at 145:95
  and 147:68 respectively.

## Implementation and comparison

Previously the owned state exposed only stops. Stop::diagnostic now recovers
both message inputs and locations, preserving the separate duplicate detail.
The new test retries a failed debit in the local model with a changed request
and maximal amount. Duplicate wins before subtraction. Equality on a distinct
key has no diagnostic. Six tests pass per profile. The replay rejects 3/3
decoded corruptions (changed tag, shortened detail, exchanged location).
No normalization, code identity comparison, new window registration or gate
requested. The generic formatting machinery, writer selection at runtime,
rendered panic text, unwinding and transaction rollback remain unresolved.
Next trace the success path through the flag load at 0x44d846b.
