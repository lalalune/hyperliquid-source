# RE-005 #3912 · VoteGlobal B in the MessagePack serializers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Action-wire, vendored-crates dependency. Reference 6ba605ccaf.
Does the second element use AssetWire in both MessagePack dispatchers?

## Observations

ELF VAs. The dispatcher labels follow RE-005-i3912-vote-global-n.
The selector subtracts 0x14 from the input word and chooses index
0x4d on borrow. Input 0x2e selects signed entry 26 relative to each
table. Both destinations load 0x8000000000000004 into r15 and the
one-byte name B into the tuple constructor arguments.

| Payload | Table | B block | Constructor | Second call |
|---|---|---|---|---|
| Owned 0x46bae40 | 0x7d71e4 | 0x46bc8ec | 0x471cd40 | 0x46bc99b |
| Named 0x46c3d40 | 0x7d7904 | 0x46c57ec | 0x471c8e0 | 0x46c589b |

Both pass +16 to 0x46749d0. When the return word equals r15,
edx and ecx receive the two dwords at +8 and +12. They go to
0x46744f0, which forwards them in esi and edx at 0x467450b.
This is the only direct E8 candidate for 0x4670210 in .text.
The caller checks for tag 28, copies the 24-byte error on that
path and otherwise appends a 64-byte Content entry.

FDE 0x12b4bd0 covers [0x4670210, 0x467030a). At +7 the input
discriminant is compared to one. On inequality +159 stores tag
14 without allocation. On equality +16 stores tag 3 and the input
word. The first 64-byte box contains this value. At +72 tag 19
wraps that box with the nine bytes AssetWire at 0x7db4ea. The
second 64-byte box receives this newtype. At +144 the result
uses tag 15 with the second pointer at +8. The null branches
and unwind calls are preserved in census.json.

## Interpretation and control

This agrees with Option<AssetWire> where AssetWire wraps u32.
The visible B model at src/node115-alt-trading-action-serialize/src/vote_global.rs
uses Option<Unvalidated<u32>>. Its control **also passes** the 222-byte
tuple field comparison at 0x46744f0. The two parent object bodies are
byte-identical, but the call relocation names different callees.
Following the linked call in each build resolves the distinction.
The control callee differs outside relocations at +90 alone (11 vs 9)
and references Unvalidated. The check saves both sets of relocations,
the control bytes and the parent's shared bytes. This independently
supports the wrapper found for pretty JSON at 0x4675a10.

The driver roots named MessagePack and adds struct and struct-variant
users of the generic to keep it out of line. These are code generation
inputs only. The owned caller is traced in the node. Neither whole
dispatcher is reproduced. Final wire bytes and input validation remain
unmeasured. No change to the shared model.

## Comparison and limits

Two clean builds agree. The new 250-byte function has 212 raw equal
bytes and 210/210 equal outside ten four-byte PC32, GOTPCREL or PLT32
fields with addend -4. The linked comparison passes too. The
checker resolves literals, GOT slots, direct calls and the unwind
import. It rejects short and extended bodies and flips one bit per
byte, checking changed destinations within masked fields. The CFI
agrees excluding CIE distance, personality, PC and LSDA displacements.
All 37 LSDA bytes at 0x3444b4 agree. No vtable dispatch identified.

The parent has 204 raw equal bytes and 202/202 outside five relocations.
RE-010-alt-action-serializers already registered it. Only the callee
is counted. The allocator spans 194/178 bytes (node/build), and parent
growth spans 100/94. All 30 differing unmasked bytes
in the 1005-byte Content drop at 0x46ecd10 belong to fifteen direct
calls to 0x3d90d10. The compiled drop calls itself at all fifteen
offsets. Its linked bytes agree with the nested node body outside
the same 13 object relocations. The outer mismatch remains recorded.
This is helper context only. No calls were added to the mask.
Allocation error and cleanup panic agree outside relocations. Both
personality routines span 1439 bytes. Personality equivalence, final
placement, first-element serialization and helper closure remain open.
No gate change. Next resolve the key store order of the HH mode field
at 0x4678210.

## Replay

From the Linux x86-64 repository root with fresh paths under work/l83.
Static only. See build.sh and offline.log for exact options, hashes
and tool versions. The scratch serde settings, ThinLTO, opt-level 3,
one driver unit, checked overflow and argpromotion are build hypotheses.
The checker uses the prior pretty packet's binding and symbol readers.

```sh
d=research/work-items/RE-005-i3912-vote-rmp-asset
unset CARGO_TARGET_DIR
bash "$d/build.sh" work/l83/r3
bash "$d/build.sh" work/l83/r4
python3 -B "$d/census.py" --builds work/l83/r3 work/l83/r4
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Add --write to the paired check for initial recording. Initial
registration uses `python3 -B "$d/register.py"` then `make catalogue`
after staging the packet.
