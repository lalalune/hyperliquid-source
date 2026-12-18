# RE-001 #3929 · Enum cleanup over 96- and 104-byte map entries

Foundation allocation, rust-core dependency. Static Linux x86-64 node
#115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c7571fdad1. Can one Rust layout explain the two unassigned
S3 ledger FDEs despite their different branch and cleanup structure?
All addresses are ELF VAs with exclusive ends.

Commit e581b217f3 registered 0x2437f80 on main. This packet keeps
its independent comparison and registers only 0x24b4070.

## Observations

| Extent | Direct references | Codegen units | Raw | Outside fields |
|---|---:|---:|---:|---:|
| 0x2437f80..0x2438189 | 2 | 2 | 480/521 | 477/477 |
| 0x24b4070..0x24b4303 | 7 | 16 | 613/659 | 611/611 |

At 0x2480c30 the caller multiplies a tree slot by 376, adds 360,
frees a vector with 32-byte elements, then adds 24 before calling
0x2437f80 at 0x2480c65. At 0x24abec4 a different caller adds 56
before a tail jump to 0x24b4070. The full direct site list is in
census.json. These parent strides exceed the size required by the
owned fields. The probe does not reconstruct the entire parent value.

Both functions use signed minimum for a tree and signed minimum plus
one to distinguish the other variant or absent optional map. The first
map uses 96-byte compact rows, the second at +104 has 104-byte rows,
and the optional one at +144 returns to 96 bytes. The shorter function
reuses the loop at 0x2437fb7. The longer has three distinct calls to
0x2448aa0. The large-tree helper at 0x247e180 reads a leaf length at
+1110, consistent with eleven 100-byte key/value pairs plus the node
header and parent index. Compact storage includes alignment padding.

## Inference and measurement

probe.rs models a 20-byte key paired with nine or ten u64 words.
The long variant groups the first two maps in a nested record. The
short variant holds the first map type alone. Key identity, scalar
payloads, exact variant semantics and source type names are unknown.
Flattening the nested record preserves field offsets but removes one
six-byte panic cleanup call, yielding 515 and 653 bytes respectively.

Both matching symbols are core::ptr::drop_in_place. Of 1,180 bytes,
1,093 agree raw and 1,088/1,088 agree outside 23 compiler relocation
fields. None is wholly raw equal. bodies.bin concatenates the two
complete symbols. Each field is PLT32 or GOTPCREL, four bytes with
addend -4. The script checks every root destination, the allocator
and panic slots and unwind import. Root CFI agrees after trimming
trailing zero padding and both 48-byte exception tables agree.
The same masked shapes also occur at 0x51c4200, 0x1c5d950, 0x4c32f40
and 0x4df7f70. The second already has rust-core attribution, the
others lie outside the lane. None is registered here.

All four direct helper bodies qualify in the two-unit build. The
16-unit build reproduces the 39-byte cleanup at 0x24adbf0 and
187-byte optional cleanup at 0x24b5cc0. Its 938-byte dying_next at
0x2448aa0 has 766 non-relocation differences. Its 849-byte tree
drop at 0x247e180 has 14. The mismatches are preserved in probes,
including both hashes and every differing offset. The two-unit
matches for these shared destinations do not establish a single
joint build. No helper credit. The runtime callees, indirect edges,
unwind personality, cleanup helper CFI, other data and ELF placement
remain open. No gate changes. Next investigate 0x24c3c50, which
reaches the longer drop at three sites.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, Capstone 5.0.7 and rustc 1.95.0. The verifier builds jemallocator
offline from the locked upper-struct-drop-glue harness. It compiles
each configuration twice with ThinLTO, overflow checks and linking
disabled. No captured binary or probe runs.

```sh
p=research/work-items/RE-001-node115-map-choice-drops
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

Use `--generate` for initial evidence and `--register` then
`make catalogue` for dep-rust-core-02. See offline.log for changed
opcode, truncation, flattened layout and 23 redirected field
controls. Each redirect passes masked comparison and fails the
independent destination check.
