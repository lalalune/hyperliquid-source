# RE-008 #3928 · Delegations from a MessagePack byte buffer

Staking. Static Linux x86-64 node #115 ELF virtual addresses.
artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 3e717744e0 plus the [EpochState comparison](../RE-008-staking-epoch-bytes/).

## Evidence

Does the byte-sequence visitor default the second map? In the
0x31fa240..0x31fc139 MessagePack reader, 0x31faf8a calls the complete
0x2fbed60..0x2fbf023 FDE. Its two invalid_length calls use the same
34-byte diagnostic, `struct Delegations with 2 elements`, at 0x794c77
via 0x64644a0. The arguments distinguish the missing positions.

| Observed site | Callee | Rebuilt operation |
|---|---|---|
| 0x2fbed99 | 0x2f7fe90 | invalid_length with zero elements |
| 0x2fbedde | 0x35ff260 | visit_u8 for the nested user map |
| 0x2fbee63 | 0x35fe7c0 | visit_u8 for the validator map |
| 0x2fbef39 | 0x2f7fe90 | invalid_length with one element |
| 0x2fbef64 | 0x39362c0 | tree destructor |
| 0x2fbef8c, 0x2fbef97, 0x2fbefe3 | 0x452f350 | ring slice destructors including unwind |
| 0x2fbf010 | 0x3018260 | first map cleanup |

This supports two required positional fields. Each visitor can reject a
single u8. The continuation for a successful first element need not be
reachable on a real byte string. No general map decoding or input
acceptance claim follows. The map names and layout witnesses come from
[the staking decoders](../RE-008-alt-staking-decoders/). Stride 56 at
0x2fbef82, 0x2fbefa5 and 0x2fbefed is consistent with a 20-byte user
key and 32-byte inner map with alignment padding. The body alone cannot
determine the contents of UserDelegation.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, pyelftools
0.33 and Capstone 5.0.7. Use three fresh output directories under work/.
The temporary crate takes the existing staking decoder source through
Delegations and the [action reader](../RE-002-node115-elf-rmp-action-readers/)
locked graph and allocator interface. The staged types/src/lib.rs hash is
`2a58eea558d3e5bdddc55487a68b138f2ec1c32c3f0cfbf4385f8b2b611d1c5c`.
Cargo is offline. No final link, node execution or probe execution.

~~~sh
p=research/work-items/RE-008-staking-delegations-bytes
bash "$p/build.sh" work/del-a
bash "$p/build.sh" work/del-b
bash "$p/build.sh" work/del-c control
python3 -B "$p/verify.py" work/del-a work/del-b work/del-c > work/del-replay.log
cmp "$p/offline.log" work/del-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2fbed60 --stop-address=0x2fbf023 artifacts/node/115/hl-node
~~~

## Comparison and limits

Default ThinLTO yields 596 bytes with the ring cleanup out of line.
Two builds with import-instr-evolution-factor=0.3 on the final crate
agree. This is a reproducing option with no claim of original flags.
619/707 bytes agree raw, 615/615 outside six PC32, eleven PLT32 and
six GOTPCREL fields. All fields are four bytes with addend -4.
The complete body agrees after applying the observed destinations minus
four minus field VA. This tests placement consistency. Only this FDE
matches among 65 of the same length. The checker rejects swapped
125-byte visitor destinations, omitted fields, shifts, truncation and
single low-bit changes to the placed code. bodies.bin is the unlinked
body. census.json includes target and control bytes. Use --write to
regenerate, followed by python3 -B "$p/register.py" and make catalogue.

The 63 CFI and 76 LSDA bytes agree. The CIE agrees after personality
placement. Vtable 0x64624d0 and its 23-byte Expected::fmt match the
EpochState method. Location 0x6473f88 agrees in file suffix and line
1096 column 17 only. Six helper bodies match outside their own fields.
Tree drop (240 vs 1,065) and slice drop (148 vs 308) differ. External
sdallocx, _Unwind_Resume, recursive placement and whole-component
identity remain open. No gate change. Next compare the inner tree drop
inside the 56-byte row destructor.
