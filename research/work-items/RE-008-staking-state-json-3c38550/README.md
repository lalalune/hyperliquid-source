# RE-008 #3928 · CStaking pretty JSON at 0x3c38550

Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Staking. Reference c1a84046ff. Static ELF analysis and independent
Rust builds. Addresses are ELF VAs, end exclusive.

## Question and attribution

Does the candidate in the [mapped inventory](../RE-008-node115-staking-mapped-inventory/)
actually serialize the whole CStaking record? In 0x3d2c590..0x3d2c659
the LEA at 0x3d2c5a4 points to nine bytes at 0x7ba37f, c_staking.
The caller sends that key to 0x4713ba0, writes 3a 20, then calls
0x3c38550 at 0x3d2c5ea. The callee's FDE 0xe530b0, CIE 0xca6ed8,
covers 0x3c38550..0x3c389ff. The call block and both CFI records are
in census.json. Indirect callers and other formatter modes remain open.

At 0x3c38589 the callee writes an opening brace. It passes the first
six-byte key at 0x7b9fc3 (stakes) to 0x4713ba0 and the unshifted data
pointer to 0x420af50. It then advances through 25 more field writes,
testing the error result after each, before the Compound end call
at 0x3c38963. census.py checks all 26 source offsets, exact key bytes
and lengths. Fourteen key references occur in this FDE. Twelve are in
the called serialize_field specializations, each checked via its own
compiler relocation. Selected examples follow.

| Member | Offset | Key VA | Writer |
| --- | ---: | ---: | ---: |
| allowed_validators | 0x2d8 | 0x7b9fc9 | 0x464abb0 |
| jail_until | 0x1a8 | 0x7ba04d | 0x3d2cae0 |
| signer_to_last_manual_unjail_time | 0x1c8 | 0x7ba057 | 0x3d2cae0 |
| retired_signers | 0x1e8 | 0x7ba078 | 0x3d2c550 |
| native_token_reserve | 0x88 | 0x7ba087 | 0x464f2e0 |
| user_states | 0x228 | 0x7b9caf | 0x3d2c0d0 |
| disabled_validators | 0x310 | 0x7ba11b | 0x464abb0 |
| validator_to_state | 0x288 | 0x7ba13f | 0x3d2c2a0 |

**Inference.** This is the pretty JSON specialization for CStaking.
All fields reach their writers on the successful path. A decoder's ability
to default absent keys gives no reason to skip them here. The model
retains the MIT [trading state types](../RE-004-i3908-p02g-order-core-pretty/harness/l/src/body.rs)
including real L1Map, chrono and quantity encoders. In a disposable copy
it removes the outer derive and five skip attributes. state.rs implements
the 26 writes explicitly and shares a signer-time adapter. Exposing the
optional reserve field writer separately changes inlining. That extra
entry point is a compilation choice. No second target caller is inferred.

## Comparison and controls

The compiler STT_FUNC state agrees on 1,029/1,199 raw bytes, all 999
bytes outside 50 four-byte RELA fields, and 1,199/1,199 after placement.
Only this FDE among 17 with the same extent matches outside those fields.
bodies.bin preserves the original compiler section. census.json records
the placed bytes, all symbols, literals, target addresses, source metadata
and the local-only control. PC32 and PLT32 use S+A-P with addend -4.
GOTPCREL uses the slot VA and the three target RELATIVE addends are
checked independently. The CFI instructions agree after checking links.
No LSDA or vtable edge was found in the root. The two panic Location
records agree on line and column (664/42 and 2022/9). Source paths differ.

Dropping only the second reserve entry point yields 1,177 bytes with the
reserve key moved out of the root. The checker rejects a one-bit mutation
in each byte, each independently shifted operand, a shifted start and
truncation. It follows the actual symbols to 25 direct helper destinations.
Eighteen agree in length, CFI and bytes outside their own relocations.
Their observed subedges are diagnostics, with no registration or identity
claim. The other seven differ. offline.log gives all sizes, including the
shared signer-time adapter (102 versus 122) and reserve writer (221 versus
348). Inner value encodings, original types, transitive edges, linked
data and whole-component identity remain open. No gate change.

## Reproduce

From repository root, Linux x86-64, rustc 1.95.0, Python 3.12 and
pyelftools 0.33. build.sh shows the exact offline Cargo and rustc commands,
ThinLTO, 16 CGUs, overflow checks and saved objects without a final link.
The reused Cargo.lock SHA-256 is
`0fedf245a7058bba028daa9679832f617976c6885fde1481a22a78acee81f340`.
Neither the probe nor the captured executable runs. Use a fresh output
directory. Append --write to the census command to regenerate the body and JSON.

~~~sh
p=research/work-items/RE-008-staking-state-json-3c38550
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3d2c590 --stop-address=0x3d2c659 "$elf"
objdump -d -Mintel --start-address=0x3c38550 --stop-address=0x3c389ff "$elf"
bash "$p/build.sh" work/state-pretty
python3 -B "$p/census.py" work/state-pretty >work/state-pretty.log
cmp "$p/offline.log" work/state-pretty.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
