# RE-007 #3920 · DEX user approval and upper closure accounting

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b63d786729. Which approval states contribute the unrestricted class
at the unregistered 0x4527670..0x4527821? How many upper closure intervals
remain uncompared or contain previously placed operands?

## Evidence

Change types: non-ui

Proof of change: The [Rust projection](main.rs) separates the house kind
sentinel, optional map, missing entry, missing value and reducing flag.
The [caller study](../RE-010-node115-admission-user-class/) described the
collector. This probe handles the lookup within the approval check. Two
fresh Rust 1.95.0 release builds produce the same **610-byte** check.
The target spans **433 bytes**. The build inlines tree traversal where
the target calls 0x35bea90. One mismatch, no masks or window credit.

Test results: 324 fixture rows agree with the static reading of the
target branches and extracted tag values. The probe tests the two
storage modes and the panic at index equal to length. The verifier
rejects 13 mutations including the error-tag destination register.
An early verifier accepted a register change at +0x14c when only the
immediate was checked. The verifier now checks all five tag writes.

Runtime logs: [offline.log](offline.log) records the artifact and object
digests, caller sites, negative controls, placement offsets, live census
and test output. Reproduce in this directory with `python3 verify.py`,
`cargo +1.95.0 test --offline --locked` and `sha256sum -c MANIFEST.sha256`.
Only the new Rust code ran. The fixture oracle is a static interpretation,
without a captured runtime trace.

## Observations

The two upper collectors 0x5551540 and 0x5551920 each call through
0x64e7a90 at +0x1a3 and +0x1e7. Their shared result check uses 0x1a2.
In the callee, an out-of-range index takes the 0x156 unwrap branch.
Each row spans 0x510 bytes. Subtraction from zero overflows for the
signed minimum at +0x378, returning class one even with an approval
table. The word at +0x408 equal to 2^63 + 1 gives the same class.

* At 2^63 the null root returns 0x19d. Otherwise 0x35bea90 supplies
  a search result. On success the byte comes from node +0xe8 + 2i.
* The remaining branch calls 0x455ada0. It rejects a miss or index at
  or beyond +0x420, adds the head at +0x418, subtracts capacity on wrap
  and reads byte 20 of a 22-byte entry. The fixture splits its sorted
  deque across the wrap and compares the same keys in a multi-node tree.
* Byte two returns 0x19d. With reducing clear, a set low bit yields
  0x120. Success rereads the table tag and compares with 2^63 + 1.
  For stable present tables this gives class zero.

The names, Rust types and sorted unique key contract are inferred. Only
value bytes 0, 1 and 2 are modeled. The other byte is opaque. Class 2
in fixture output denotes an unused error payload. The error layout
adapts the MIT priority-paths probe. No helper identity is claimed.

## Upper closure snapshot

[Closure records](../RE-007-node115-dex-registry-closure/records.json)
supply 245 disjoint starts at or above 0x3800000, totaling 778,952 bytes.
The verifier decodes the target FDEs, checks exact intersections against
all shards and verifies target body hashes. Counts follow the live tree.

| At b63d786729 | FDEs | Bytes |
| --- | ---: | ---: |
| No registered interval | 177 | 742,662 |
| Other components | 20 | 18,917 |
| DEX using placed.bin | 24 | 3,905 |
| Remaining DEX registrations | 24 | 13,468 |

For the 24 DEX placed excerpts, 178 nonzero fields coincide with target
operands at originally zero RELA slots. Clearing only those fields restores
the exact prior source excerpts. They receive no independent identity
credit here. Other registrations have not been requalified as a group.
The closure includes inlined callers across components and cannot supply
the full component denominator. All gates remain unchanged.
