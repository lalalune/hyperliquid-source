# RE-005 #3917 · Tag-5 ABI fields to paired lookup keys

Component bridge, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT reconstruction from static ELF observations. Source base
44278eb963cd537077f89793e507d80184401c49. No external source.

## Evidence

Change types: non-ui
Test results: Eight locked offline Cargo tests passed. The earlier 1030 caller cases and 1021 new paired-key cases matched the static oracles at opt-level 0 and 3.
Proof of change: The earlier guarded ABI path did not construct the two lookup inputs. The new WithdrawalKeys in src/node115-bridge-request-abi links the same fields to their tree ordering and 28 initialized bytes per key.
Runtime logs: [Offline Rust and static comparison](offline.log) includes tool versions, source and FDE hashes, file offsets, original VA bytes, controls and output digests. No captured execution.

## Reproduce

From root run `bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-lookup-pairs/run.sh`.
The [earlier replay](../withdrawal-caller-guard/README.md) checks the guard
and ABI edge. The second probe follows selected move groups by propagating
R8 byte indices through the decoded operands. It assumes stable caller storage
and preserved R13 and RBP through intervening calls. The three complete FDEs
decode without gaps. The log prints selected ranges only.

## Observations

In 0x44d7210..0x44d7860 the tag 0x1a2 continuation at 0x44d74be
assembles a second key alongside the saved first one. Stack offsets below
are relative to RSP after the prologue and before outgoing pushes.

| Key | Word then address from R8 | Original | Lookup copy | Tree call |
| --- | --- | --- | --- | --- |
| Outer | [8,16) and [88,108) | +0x140 | +0xf0 | 0x44d75ac |
| Nested | [0,8) and [108,128) | +0x120 | +0xa0 | 0x44d76aa |

The tree branches can be selected independently. Each passes its copy in
RCX. On the continuation at 0x44d773e the original pair is passed in RDX
and RCX to 0x368acd0 at 0x44d7765. This binds the fields without assigning
business names. The last four bytes in each copied slot have no field
origin in these stores. Neither comparison consumes them.

FDEs 0x35be450..0x35be560 and 0x35be980..0x35bea90 load the qword at
+0, advance the query by eight, and call memcmp via 0x64dfb50 with EDX=20.
Only equality reaches CMP/SETA/SBB at 0x35be4a0 or 0x35be9d0, establishing
unsigned word order after the address. Both loops advance by 32 bytes.

## Implementation and comparison

Rust uses declaration order for logical comparison and explicit little-endian
prefix output. The probes compare 57,176 bytes per build with no masks.
One ascending fixture and every one-bit input below the caller limit exercise
the copy mapping. Four excluded high bits are covered by the earlier guard
replay. Displacing either lookup load breaks agreement with the original
prefix. Unit tests distinguish numeric order from little-endian byte order.

## Results and limitations

Field projection does not decide whether execution reaches a tree. No claim
over the alternative representation, mutation, helper closure, signing,
runtime behavior or compiled byte identity. No registration or gate requested.
Next trace 0x368acd0 consumption of both keys and the separate tagged payload.
