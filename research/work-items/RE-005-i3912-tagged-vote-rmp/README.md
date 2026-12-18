# RE-005 #3912 · VoteGlobal MessagePack map entries

Action wire / vendored-crates. Linux x86-64 node 115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. Which of the 320-byte tagged helpers reached from the
[VoteGlobal arm](../RE-005-node115-action-serialize-dispatch/README.md)
can be tied to an inner key and a matching value writer?

## Findings

The dispatcher at 0x46c3d40 subtracts 20 from the first word and
selects index 77 on unsigned underflow. Its RIP-relative table at
0x7d7904 contains signed displacements from the table base. The 24 rows
in arms.tsv are hypotheses checked by decoding each selected arm and
its outgoing call. Index 77 (DD) forwards R14 directly. The other 23
advance by eight. All return through the jump to 0x46c6170.

The model is the repository's node115-alt-trading-action-serialize
VoteGlobalAction inside Action. Serde 1.0.229 TaggedSerializer writes a
two-entry map. Each complete wrapper calls write_map_len at 0x3d4f6d0,
serialize_entry for the outer tag and name at 0x41b1ac0, a second entry
writer with its own literal, then end at 0x41aba50. The verifier resolves
the compiler's literal from an object symbol or section and compares it
to the target bytes and the length in ECX. Equal lengths alone cannot
distinguish a from c or jj from JJ. Of 25 compiled wrappers of this
length, h has no selected arm. The helper addresses for map length and
end are already registered. This build does not reproduce those two
helper bodies. Its first entry writer matches outside relocation fields.

All 24 wrapper bodies match outside the eight compiler relocations.
For each, the verifier also compares the complete object function named
by the second entry relocation with the FDE reached by that call. This
leaves 17 matching pairs. The 17 wrappers and the previously uncovered
jj writer at 0x41b19b0 are registered. Its two string calls lead to
0x41c6110 and 0x41c6610 and its two unsigned writers to 0x3d517e0 and
0x3d51450. Its overflow path references rmp-serde/src/encode.rs and
slot 0x64df520. Destination checks do not establish every nested callee's
source identity or an original payload type.

The other seven wrappers are withheld. JJ has equal writer extents but
different instructions. Q and nnn share a target 40 bytes longer than
either compiled writer. qqq is also 40 bytes short and YY is 54 short.
For l and x the model includes collection loops where the target makes
out-of-line calls. offline.log lists both extents for every arm.

## Unwind and controls

The tag and value calls share the cleanup at +281. Both compiler and
target LSDA cover [106,157) with that landing pad. The target also has a
leading [0,106) no-handler entry absent from the compiler table. No LSDA
equality or exception metadata coverage is claimed. Both cleanup calls
resolve to slot 0x64df4a0, and the resume stub at 0x63f0a50 resolves via
JUMP_SLOT to _Unwind_Resume. The replay checks all nine local branch
targets per wrapper and mutates each registered byte separately. Every
mutation fails comparison or the independent destination check.

The build uses a temporary copy of the vendored rmp 0.8.14 with only
an inline(never) attribute added to write_map_len to preserve that call.
This choice and the compiler settings were informed by the target.
The initial two-unit level-2 trial without the argument promotion pass
retained a three-byte MOV RAX,RBX before restoring the stack. Level 3
combined two cleanup predicates. Level 2 with argument promotion
reproduces the observed split tests and return. Dependencies retain
the manifest profile. No machine code is edited.

## Replay from the repository root

Use Rust 1.95.0 with x86_64-unknown-linux-gnu standard library, Python
and Capstone 5.0.7. The locked temporary static library needs no Linux
linker or network. The object reader comes from RE-001 upper L1 map
drop variants. Only the two final crate codegen units supply bodies.

```sh
p=research/work-items/RE-005-i3912-tagged-vote-rmp
python3 "$p/verify.py" | cmp - "$p/offline.log"
python3 -m unittest discover -s tests -p test_tagged_vote_rmp_115.py
python3 tools/byte_window_overlaps.py
```

Over the 18 selected complete FDEs, 0 raw-equal, 18 relocation-qualified
only, 0 unmatched. Of 5,708 bytes, 5,143 match raw and all 5,140
non-field bytes match. The 142 fields come from the original ELF
relocations. The seven withheld pairs contribute zero. No first-party
coverage, component gate or release status change is claimed.
