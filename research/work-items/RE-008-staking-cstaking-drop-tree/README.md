# RE-008 #3928 · CStaking destruction from the JSON reader

Staking, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. Reference 669267a1a0 and the
[Wei reader build](../RE-008-staking-wei-reader/). Can one build
resolve the fourteen direct helper mismatches left by the
[earlier drop comparison](../RE-008-staking-cstaking-drop/) and
follow the nested destructors?

## Evidence

The 6216-byte StrRead deserialize_struct at [0x1e91e20,0x1e93668)
matches outside its 163 object fields. At 0x1e9228e the bytes
`e8 4d e0 f1 ff` call 0x1db02e0. The PLT32 field at +0x46f
references drop_in_place of CStaking. Follow that symbol, including
its local object section. The first traversal starts at this 1236-byte
destructor and excludes the caller. Its FDE at 0x10b86d4 ends the
body at 0x1db07b4. The exception table starts at 0x1caab4.

All 25 direct helpers now agree in the reader's own build. The verifier
compares their target hashes and addresses with the old census.
records.json records all fourteen prior length differences under
recovered_direct. Selected paths follow. Offsets denote relocation
fields within the destructor.

| Field | Destination | Old length | Matched length | Inferred role and observed children |
|---|---|---:|---:|---|
| +0xf | 0x1d95f80 | 138 | 133 | Validator epoch tracker |
| +0xea | 0x1db1760 | 459 | 229 | Delegations, with tree and deque paths at 0x247c880, 0x25013a0, 0x247eb90 and 0x24ff770 |
| +0x145 | 0x1d9de50 | 134 | 327 | Jailed signer epoch tracker |
| +0x169, +0x19b | 0x2474870 | 695 | 845 | Both signer clock trees |
| +0x1ff | 0x2474d20 | 695 | 845 | Validator to Wei tree |
| +0x25b | 0x1db4530 | 201 | 612 | Pending withdrawals, two 0x2445e60 calls and cleanup through 0x1d99ec0 |
| +0x459 | 0x1d96a70 | 117 | 110 | Proposal map cleanup |

## Result cleanup

The first traversal covers 75 addresses. Four more PLT32 fields in
the matched caller at +0x1800, +0x1812, +0x1824 and +0x1836 reference
the same Result drop at 0x1d952e0. This adds two addresses to the
comparison. Tag 2 at +0x4 selects the boxed error path. It calls
0x1daeb80 and releases 40 bytes on both normal and exceptional paths.
The other branch jumps back to 0x1db02e0 at 0x1d95313. The verifier
requires the same symbol placement as the first traversal.

The ErrorCode helper at 0x1daeb80 has one runtime dispatch. The load
at 0x1daebbb gets the first vtable word through R12. The branch at
0x1daebc2 skips the call through RAX at 0x1daebc7 when this is null.
The dynamic method and concrete error type remain unknown.

## Implementation and comparison

Use the independent Rust state model with both Round and Hash32
walks, eleven library codegen units and final ThinLTO import limit
95. The earlier comparison used a different harness configuration.
This experiment changes multiple factors and does not isolate a
single causal flag. The type names follow the model. Equivalent
layouts can produce the same destructor.

Two builds produce identical results. Follow every PLT32 field
including tail jumps until the unwind PLT. Resolve local definitions
by object, section and name. Undefined direct callees require a
unique global definition. The verifier compares both the complete
target extent and its instruction references before following each
edge. Repeated symbols must resolve to one VA. Five addresses have
multiple symbols. The 84 symbols reduce to 77 addresses with 70
distinct unplaced bodies. Alternative names must agree on the bytes,
field destinations, CFI and LSDA. Each address counts once.

| Measure | Result |
|---|---:|
| Complete FDEs in this comparison | 77 |
| Bytes | 28,764 |
| Equal before placement | 26,929 |
| Equal outside the 484 four-byte fields | 26,828 of 26,828 |
| Equal after target-derived placement | 28,764 |
| CFI and LSDA bytes | 3,603 and 1,748 |

* 229 PLT32 fields include 39 to 0x63f0a50. Its jump goes through
  0x64ee178, a JUMP_SLOT for _Unwind_Resume.
* 227 GOTPCREL fields use 0x64df4a0, 0x64df4c0 and 0x64df830.
  These resolve to 0x635de30, 0x1680cab and 0x1680c10. For 72 of
  73 register calls the ordinary predecessor paths trace back to
  loads of 0x64df4a0. For example, in 0x24fe800 the first three
  calls through R12 use the load at +0x7a and the next three through
  RBP use +0x11b. This analysis assumes the SysV callee-save convention
  and does not propagate register state across exceptional edges.
* 28 PC32 fields reference navigate.rs Locations at 0x642fba8
  and 0x642fc20. Both the file at 0x43a956 and the line and column
  pairs 600/48 and 198/39 agree. No static vtable reference.
* The verifier places the FDE back-reference, initial PC and LSDA
  pointer and compares the full FDE. It checks both CIE forms and
  places the indirect personality reference through 0x64efa28
  to 0x5cad7b0. Exception tables compare without masks.

A shifted start, truncated body, changed opcode and incorrect initial
PC fail. A bit flip in each placed field passes its mask and fails
full comparison. The set drops at 0x2428250 and 0x246e3a0 have
identical object code but differing linked bytes. Substituting the
former at 0x1d9de50+0x135 demonstrates this ambiguity.

## Reproduce

From the repository root on Linux x86-64 with rustc and cargo 1.95.0,
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. Use the two existing
Wei builds or fresh output names. Static analysis only. No final link
or execution of captured or candidate programs.

~~~sh
p=research/work-items/RE-008-staking-cstaking-drop-tree
b=research/work-items/RE-008-staking-wei-reader/build.sh
bash "$b" j73
bash "$b" k73
python3 -B "$p/verify.py" work/json5/{j73,k73} >work/drop-tree-replay.log
cmp "$p/offline.log" work/drop-tree-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x1db02e0 --stop-address=0x1db07b4 artifacts/node/115/hl-node
~~~

Use --write to regenerate records.json. Each entry in symbols gives
the sorted object index, function name and PLT32 names in field order.
The records retain the unplaced bytes and the target instruction at
each field.

## Limits

The addresses come from #115. This checks consistency of the observed
layout. The allocator, panic, personality and dynamic unwind endpoints
are boundaries. No new registry credit. The root was already compared
as a twin of 0x18a2700 and the descendants have separate windows.
The rest of the caller's references remain open, including the
unequal map visitor. Next resolve the two signer clock
replacement paths in the caller's map visitor at 0x1d793e0.
