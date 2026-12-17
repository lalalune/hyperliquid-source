# RE-005 #3912 Native governance Action to MessagePack

Action-wire, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7d5b11412db29283402435dead57e1873f43618d. Static observations and
independent Rust projection. No captured execution.

## Reproduce

From root run
`bash research/work-items/RE-005-node115-action-named-wire/governance-dispatch/test.sh`.
tests.log records versions, source and lock digests, and locked offline
debug and release results with checkout prefix removed. The two earlier
inner probes also replay exactly. dispatch.py reuses the proposal fixtures
and Trace hooks from ../gov-propose-inner and RE-015's static evaluator.
It handles the accumulator immediate subtraction at 0x2bcbbf8 using the
verified instruction and evaluator flags. The serializer starts in RDX.
The previously synthetic tag and variant context is unused. Allocation
and memcpy are modeled. Scalar failures are injected.

## Evidence

target.log records ELF VA FDE starts, exclusive ends, sizes and hashes,
raw dispatch and arm bytes, and two signed table entries. In
[0x2bcbbf0,0x2bce565) the first u64 minus 0x86 selects a displacement
relative to 0x6095dc (below base selects 20). Only these two arms were
followed through return.

| Tag | Index | Arm | Call | Body | Wire name VA |
|---|---|---|---|---|---|
| 0xb7 | 49 | 0x2bccae9 | 0x2bccb4e | 0x2407d40 | 0x60c6d6 |
| 0xb8 | 50 | 0x2bcbf3b | 0x2bcbfa0 | 0x24119f0 | 0x60c6e0 |

Both advance RSI by eight and pass four string slices and the serializer
pointer via the stack. Route rows give the arm, call, body and all four
VA/value pairs. The last two slices are type and the lower camel case
name. Wire rows give map flag, native record through last field, prefixed
output, synthetic string base and bytes (- for none). Stop rows give
one-based call, retained length, argument and target error triple.
Each one-bit change to the name displacement or length changes map output
at all 16 inputs. See ../gov-propose-inner and ../gov-vote-inner for the
nested field calls.

## Implementation and limitations

Previously only typed inputs reached the writer. In
src/action-wire/src/user/msgpack/governance.rs from_governance_record
joins tag_to_index with the two payload layouts and a borrowed UTF-8
resolver. Offsets relative to payload are 0/24 for proposal strings
(pointer +8 and length +16), 48 for chain ID, 80 for nonce, 88/89 for
chain/category. Vote uses 0/32 for chain ID and proposal ID, 64 for nonce
and 72/73 for chain/choice. These are minimum readable prefixes, not
claims about full Action size.

tests/governance.rs checks 32/32 wires through encode and try_append,
204/204 first errors with prefixes, helper values and call counts.
Every shorter prefix, invalid tag and selector, wrong string length and
overflowing pointer is rejected by Rust. These defensive checks are
local policy. No target behavior inferred for invalid memory or enum
values. No native ABI, allocation failure, compiled comparison, masks,
registration or gate claimed. Next trace the enclosing serializer's
mode selection and propagation of the returned error.
