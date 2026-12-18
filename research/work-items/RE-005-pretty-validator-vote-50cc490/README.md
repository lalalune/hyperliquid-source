# RE-005 #3912 · ValidatorL1VoteAction pretty JSON at 0x50cc490

Action-wire on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 0c6e1315a4 plus the [pretty operation packet](../RE-005-pretty-operation-50c35b0/).
The bounded question is which serializer the YY payload calls at 0x5122a42.
All addresses are ELF VAs. Static only. No target or probe execution.

## Evidence

The [earlier YY comparison](../RE-005-i3912-pretty-vote-variants/) found a
4,267-byte candidate. The actual .text FDE spans [0x50cc490, 0x50cd9aa).
Three E8 sites at 0x5048a6d, 0x5122a42 and 0x5327be2 call this start,
test rax and branch on nonzero. These are in FDEs starting at 0x5048750,
0x51228b0 and 0x5327a50 respectively. The middle one is the YY writer.

At 0x50cc4a1 the selector reads the first word through rdi. The unsigned
comparison and cmova at 0x50cc4b6 and 0x50cc4be select index 5 for
words through 0x800000000000000c. Larger words subtract
0x800000000000000d modulo 2^64. The dispatch at 0x50cc4d3 assumes valid
inputs. The seven signed displacements at 0x91a280 give these entries.

| Index | Tag | Entry | Call evidence |
| ---: | --- | --- | --- |
| 0 | D | 0x50cc4d5 | tag at 0x91b6aa, escape at 0x50ccb5e and 0x50ccbcb |
| 1 | Q | 0x50cc6ba | 0x50cc6d4 opens a pair |
| 2 | C | 0x50cc5ba | 0x50cc5d4 opens a pair |
| 3 | P | 0x50cc63a | 0x50cc654 opens a pair |
| 4 | G | 0x50cc53a | 0x50cc554 opens a pair |
| 5 | O | 0x50cc735 | 0x50ccd07 calls 0x50c35b0 |
| 6 | E | 0x50cc79a | 0x50cc7b4 opens five fields |

All four pair calls set ecx to 1 and r8d to 2, then call 0x4fcdae0.
The letters live consecutively at 0x91b6aa in DQCPGOE order.
Arm E calls 0x4fcde40. At 0x50cc833 it stores the two bytes for colon
and space. The writer reload at 0x50cc841 precedes the token load at
+8 and decimal conversion at 0x50cc84d. technicalStaker at +16 goes
to 0x4e1c140 with a 42-byte buffer and 20 input bytes. The +36 argument
at 0x50cc910 goes to 0x5131050, which loads treasuryStaker at
0x91b63e. The final addresses at +56 and +76 use 0x5131710 with the
keys treasuryEvmAddress and evmRebalanceContract. Each result is
checked. The nonzero branch after 0x50cc902 returns through 0x50cd40a.
The normal close at 0x50cc97a goes to 0x51318d0 then clears eax.
Depth overflow and underflow calls end the extent at 0x50cd997 and
0x50cd9a4.

## Implementation and comparison

[build.sh](build.sh) reuses the RE-010 rmp0814 harness and locked graph.
It applies the sibling fields.patch to private MIT source copies, then
[vote.patch](vote.patch) specializes the Serialize implementation from
src/node115-alt-trading-action-serialize. The inferred Q, C, P and G types
follow that crate. The borrowed Vec probe keeps variable lengths at both
tuple and struct openings. It roots the nested operation, a second reserve
element type and the two modules' struct openers. The name final_field
comes from the operation probe. Here that method selects a constant key
for the third field, with two more fields written before end.

Two clean ThinLTO builds agree on the STT_FUNC body, fields, linked
helper comparisons and frame. One writer qualifies, zero are raw-equal.
[bodies.bin](bodies.bin) holds 5,402 unplaced compiler bytes with 5,010
raw equal and 4,954/4,954 fixed bytes equal. [census.json](census.json)
retains 22 PC32, 72 PLT32 and 18 GOTPCREL fields, all four bytes with
addend -4. [census.py](census.py) blanks the target body with both 00
and ff and places each reviewed destination relative to the field end.
It verifies the literal pool, switch displacements, diagnostic records,
memcpy slot (five calls and eight register loads) and three panic slots.
CIE and CFI programs agree with no LSDA. The placed result is diagnostic.

The control uses ordinary token serialization. It retains 5,402 bytes
and 112 fields but changes 25 fixed bytes starting at 0x50cc841.
[offline.log](offline.log) records every such position. Moving any single
destination by one, dropping any relocation, changing either fixed
endpoint, changing the placed endpoints or changing the length by one
fails comparison. The final four bytes are a call operand.

## Limits

All 16 direct helper rows agree outside their own fields. The two
identical compiled struct opener definitions are checked together.
The nested operation object and fields agree with the sibling packet
including its 225 relocations. No helper or twin credit is taken.
The five diagnostic records have the expected serde_json source suffix.
The full paths differ and four coordinate pairs differ. Their assignments
are by role. No vtable operand was identified. Nested helper relocation
and unwind closure, original build settings and types, and whole-ELF
identity remain open. No gate change. Next compare the seven-entry
dispatch at 0x50cd9b0 and identify its output representation.

## Reproduce

Run from repository root on Linux x86-64 with rustc and Cargo 1.95.0,
GNU binutils 2.42, Python 3.12 and locked offline dependencies. Use fresh
directories. The build sets 13 dependency units and six final units.

```sh
d=research/work-items/RE-005-pretty-validator-vote-50cc490
(cd "$d" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
objdump -d --no-show-raw-insn --start-address=0x50cc490 --stop-address=0x50cd9aa artifacts/node/115/hl-node
bash "$d/build.sh" work/aw24a
bash "$d/build.sh" work/aw24b
bash "$d/build.sh" work/aw24control control
python3 -B "$d/census.py" --builds work/aw24a work/aw24b work/aw24control
python3 -B "$d/census.py"
python3 -B tools/byte_window_overlaps.py
```

Append `--write --register` to the three-build census command to regenerate
the packet and register through register_census_delta and byte_windows_io
in fp-action-wire.json. Run `make catalogue` after registration.
