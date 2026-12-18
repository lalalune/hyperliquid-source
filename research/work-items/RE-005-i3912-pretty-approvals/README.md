# RE-005 #3912 · Pretty JSON approvals, votes and withdrawals

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 92966d3548 plus the sibling RE-005-i3912-pretty-address profile.
This tests whether one build recovers six tagged payload writers including
their field order, literal bindings, input widths and unwind programs.
All addresses below are ELF VAs. No captured binary or driver was executed.

## Evidence

The caller at 0x36aef70 adds eight to the payload pointer and builds a
descriptor containing Action, the variant, type and the wire tag. The
census checks each 100-byte call block including lengths and E8 destination.
ApproveAgent3 uses the tag approveAgent and struct name ApproveAgentAction3.
Both withdrawal tags retain their initial capital and Action suffix.
The other three tags use lower camel case. Ranges are full .text FDEs
with exclusive ends. The last column is the compiled length at threshold 245.

| Variant | Call | Extent | Raw equal | Outside relocations | Control |
| --- | --- | --- | ---: | ---: | ---: |
| ApproveAgent3 | 0x36b0340 | 0x44b7b70..0x44b7d5d | 424/493 | 417/417 | 347 |
| ApproveBuilderFee | 0x36b1064 | 0x44c8950..0x44c8b45 | 432/501 | 425/425 | 347 |
| UserSetAbstraction | 0x36af273 | 0x44ca6c0..0x44ca917 | 522/599 | 515/515 | 468 |
| ValidatorSignWithdrawal | 0x36b047b | 0x44cd620..0x44cd8ef | 637/719 | 627/627 | 470 |
| VoteEthFinalizedWithdrawal | 0x36af624 | 0x44ce360..0x44ce624 | 623/708 | 616/616 | 459 |
| GovVote | 0x36af2dc | 0x44d0840..0x44d0aa3 | 536/611 | 527/527 | 468 |

In both approvals the signature chain ID starts at +24, chain at +84,
nonce at +56 and address at +64. The first passes the payload base to
0x465b8c0 for agentName after agentAddress. The second passes it to
0x4647370 for maxFeeRate before builder. At 0x44ca81c the abstraction
pointer is payload+60, just before the chain byte. GovVote instead
passes +73 to 0x3c32f80 after formatting id at +32. At 0x44d096a and
0x44d096f the output and input lengths are 66 and 32. Address calls
use 42 and 20 with the same target 0x3ee7590.

The withdrawal writers both visit user and destination first. For
ValidatorSignWithdrawal the addresses start at +88 and +108. The writer
passes +0 for usd, loads nonce at +8 and advances to +16 for signature
at 0x44cd817. For VoteEthFinalizedWithdrawal they start at +48 and +68.
The nonce load at 0x44ce51f uses +32, usd uses +40 and ethTxHash uses
the payload base. The two-byte colon-space store follows a branch to
reserve when remaining room is at most one. The error path calls syntax
and the unreachable branch references ser.rs line 664 column 42.

## Implementation and comparison

The Rust driver adapts the adjacent pretty-address experiment and the
repository's src/node115-alt-trading-action-serialize payload definitions.
The field types, inlining choices and meaning of the formatted values
are inferences. Companion and Aux constrain specialization only. The
driver represents the signature as two U256 fields and a byte, and
ethTxHash as a newtype around 32 fixed bytes. No signing is involved.
The scratch serde_json copy uses the sibling borrowed-writer profile.
The locked rmp0814 harness supplies dependencies. rustc 1.95.0 uses
ThinLTO, 16 codegen units, optimization level 3 and overflow checks.

At threshold 250 two independent builds agree on all object excerpts
and census records. Of 3,631 bytes, 3,174 agree raw. All 3,127 bytes
outside 126 four-byte PC32, PLT32 or GOTPCREL fields agree in both
objects and linked bodies. Six qualified, zero raw-equal and zero
unmatched functions in this sample. No helper credit. bodies.bin holds
object bytes before linking. census.json retains RELA records (addend
-4), raw differences, calls, GOT resolutions, literal and location
bindings, FDEs and helper comparisons. The CIE and unwind program
including range and length agree for each arm, excluding initial PC
and CIE distance. None has an LSDA. Every single-byte flip outside the
mask fails comparison. Flipping each masked byte changes its destination.
Truncation fails.

In the second control, dropping the two same-module uses of Signature
and EthTxHash and allowing GovChoice to inline gives 703, 690 and 505
bytes for the two withdrawals and GovVote respectively. The other three
lengths survive. The shorter withdrawal calls omit the field name and
length arguments. In the shorter vote arm the choice uses a single map
entry call instead of separate key and choice calls.

Nine direct callees agree outside relocations, including 0x46467c0
and 0x4653400. Seven also have equal CFI. The compiled end helper at
0x44f4f10 has four extra zero bytes in its FDE. The syntax helper at
0x5c54800 still needs exception table comparison. Compiled/target
lengths differ for 0x471ba50 (642/784), 0x466ce30 (992/253), 0x4643540
(204/334), 0x4713ba0 (377/520), 0x3ee7590 (84/260), 0x465b8c0 (228/387),
0x4647370 (147/307), 0x3c29af0 (102/457) and 0x3c32f80 (87/311).
No vtable dispatch observed in the six bodies. Helper closure, nested
data, final placement, behavior and component identity remain open.
No gate change. Next compare the string escaping boundary for maxFeeRate.

## Reproduce

From repository root, use fresh output directories. offline.log records
builds staged under work/new14 and the comparison and control output.

```sh
d=research/work-items/RE-005-i3912-pretty-approvals
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" work/fresh14a
bash "$d/build.sh" work/fresh14b
bash "$d/control.sh" work/fresh14a
bash "$d/control.sh" work/fresh14b
python3 -B "$d/census.py" --builds work/fresh14a work/fresh14b
python3 -B "$d/census.py"
python3 tools/byte_window_overlaps.py
```
