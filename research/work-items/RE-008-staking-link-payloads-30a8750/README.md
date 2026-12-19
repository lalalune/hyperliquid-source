# RE-008 #3928 · Which StakingLink variants fit both payload families?

Staking. Static Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 5b75fa47b9. Addresses are ELF VAs, ends exclusive.

## Question and observations

[The enum comparison](../RE-001-node115-foundation-staking-link-enum/)
found the three names and reached the low payload family with 6,569-byte
compiler bodies and direct any_num calls. The [epoch harness](../RE-008-alt-epoch-records/)
gave six 6,571-byte matches but used Linked, Staker and a fourth None
variant. Can one build explain the names, field strings, GOT calls, full
payload extents and numeric helpers simultaneously?

The tag decoder at 0x32624a0 calls 0x468cd50 via the PLT32 field at
+0x4d7. This visitor's PC32 field at +0x79 references three slices
at 0x6491e68. The same compiler symbol and all three string lengths,
order and contents agree. Payload +0x132a gives the field. The
one-element expectation slice at +0x155a distinguishes the two arms
with the same field. Both copies use the same two numeric GOT slots
at +0xa8 and +0x8d9. [records.json](records.json) retains their slot
addresses and RELATIVE destinations.

| Index and wire name | Payload pair | Diagnostic pair | Field | any_num pair |
|---|---|---|---|---|
| 0 Requested | 0x31311b0, 0x4bca7f0 | 0x6464a60, 0x6499e78 | staking_user | 0x3477520, 0x33e1880 |
| 1 TradingUser | 0x30a8750, 0x4a33560 | 0x6464a40, 0x6499e68 | staking_user | 0x344d1c0, 0x348ae40 |
| 2 StakingUser | 0x338e710, 0x491a300 | 0x6464a50, 0x6499e88 | trading_user | 0x33d2170, 0x33dcf00 |

The tag's own indirect call via 0x64e3be8 reaches 0x33df510. Its
compiler symbol now has the target extent of 944 bytes, versus 969 for
the original four-variant build. This supports the three observed wire
names. The original Rust identifiers and internal module are unknown.

## Implementation and controls

build.sh copies the MIT epoch harness under work/ and changes only the
StakingLink enum in l/src/small.rs. It retains the locked dependency
graph and maps rmp-serde paths to the observed vendor prefix as in
[the descriptor comparison](../RE-008-staking-decoder-data-30c6800/).
The control builds the same sources with the original enum. Every
unplaced payload hash still matches the registered candidate under both
definitions. Four of six control expectation strings fail, despite the
text match. The earlier packet and its evidence are unchanged.

Two independent corrected builds agree on 15 distinct FDEs, comprising
six payloads, the selector, the name visitor and seven numeric callees.
These are existing comparisons. Totals over target extents count a
shared helper only once. 44,257/46,267 bytes equal raw, 44,211/44,211
equal outside 514 four-byte compiler relocation fields (PC32, PLT32 or
GOTPCREL). The mask triples in records.json are offset, type and addend.
The verifier follows each any_num object reference to its compiled
definition and checks the two corresponding call slots per pair,
including the second payload family. It checks 104 descriptor references
in the payloads and selector against 18 objects, CFI after checking
the CIE and FDE links, personality and LSDA pointers, and 532 LSDA bytes.
Some numeric FDE records exceed the previous 128-byte read, so this
packet reads the length before comparing. One-byte shifts, truncations
and opcode mutations fail for all 15 bodies. See [offline.log](offline.log).

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), release ThinLTO, checked
overflow, v0 symbols, Python 3.12, pyelftools 0.33 and Capstone 5.0.7.
From the repository root use fresh destinations and cached crates.
No target or harness executable runs.

~~~sh
p=research/work-items/RE-008-staking-link-payloads-30a8750
bash "$p/build.sh" work/link-a
bash "$p/build.sh" work/link-b
bash "$p/build.sh" work/link-old control
python3 -B "$p/verify.py" work/link-a work/link-b work/link-old >work/link-check.log
cmp "$p/offline.log" work/link-check.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x30a8750 --stop-address=0x30aa0fb artifacts/node/115/hl-node
~~~

Append --write to the verifier command to regenerate records.json.
The enclosing deserialize_enum remains 546 versus the 555-byte caller
in the earlier comparison. Deeper visitor targets, complete relocations,
the formatting dispatch beyond Expected::fmt and whole-component
identity remain open. No new window or gate credit. Next test whether
the error-retention consumer from the enum comparison preserves this
payload family while restoring the enclosing reader's argument form.
