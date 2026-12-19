# RE-001 #3906 · Which part of a removed value does cleanup own?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One L1Map method from the foundation inventory, reference 384836c2c7.
The FDE at 0x11a5bf8 covers [0x2dcc970,0x2dccdf0). No caller or
helper credit.

## Target observations

The two direct E8 sites found in .text on instruction boundaries from
enclosing FDE starts are 0x2e174b7 in 0x2e157c0 and 0x2e1fbe9 in
0x2e1f9b0. The latter passes stack +0x1e8 for the output, the map
pointer from stack +0x28 and stack +0x130 for the key. At 0x2e1fbf8
it checks the qword at stack +0x1f8 for the high bit alone.

Tree search compares 32 bytes at 0x2dcca09..0x2dcca14. Compact removal
scales the index by 120 at 0x2dccb03. The qword at row +48 is saved
in R13 and compared against 0x8000000000000000 at 0x2dccd09. On the
tree path, even a miss can reach the length test against 32 at
0x2dccbfe. During unwinding, the 88-byte result begins at stack +32,
but 0x2dccdd1 tests stack +48 and 0x2dccdd8 passes that address
to 0x2dfd4b0. Its locked decrement follows the pointer at +56 and
iteration steps by 360. Thus the cleanup pointer skips the first
16 bytes of the value.

## Compiled comparison

[group.rs](group.rs) adapts the independent nested layout in
[map-owned](../RE-001-node115-foundation-map-owned/owned.rs) to
[base L1Map](../../../src/node115-base/src/l1_map.rs). The key model
is a byte array. The value contains a header and a group with a
vector and shared owner. The payload models stride and unwind
behavior. Neither the application type nor the nested payload
dispatch at 0x2309b80 is established by this comparison.

Two independent ten-unit rustc 1.95.0 object builds agree. With
group replacement and vector drop callers retained, 1117/1152
bytes agree raw and all 1116 bytes outside the fields agree.
Omitting those callers with `--cfg control` gives the same length
and **one** unmasked difference at +1132. That build passes stack
+32 to a whole-state drop. No other FDE among 18 of the same
length qualifies. Each one-byte shift and each individual byte's
low-bit flip fails with destination checks.

[compare_group.py](compare_group.py) checks seven PLT32 fields and
two GOTPCREL fields with addend -4. Replaying their destinations
into a scratch copy reproduces the full body. The unplaced object
bytes remain in bodies.bin. External memcmp uses 0x64dfb50, cleanup
panic uses 0x64df4c0 and unwind resume uses 0x63f0a50. The CIE,
CFI instructions and 40 LSDA bytes at 0x2825c4 agree. There are
no other direct data or vtable references in the method.

Ring search 0x24c87d0, tree removal 0x26e06a0 and wrap copy 0x24e3a70
qualify. Collection 0x234cae0 differs in length (803 versus 899),
tree drop 0x247d530 differs at +141 of 206, and group drop 0x2dfd4b0
is 242 versus 210. Separate builds with
`--cfg control --cfg drop_roots` retain by-value group and group-vector
destruction. Five units recover the tree drop and sixteen the group
drop outside relocation fields. See the separate_build records in the
census. These checks match the demangled symbol, extent, operands and
code independently. Collection remains a call binding only. Next
isolate the collecting iterator and its unwind cleanup. Recursive helper
and data coverage, final linking and foundation identity remain open.
No gate change.

## Reproduce

Run from the repository root with Python assertions. The existing
validator removal builds supply locked offline jemallocator trees.
No captured or compiled executable is run. [offline.log](offline.log)
records versions, input hashes, raw bytes, helper results and controls.
[census.json](census.json) preserves relocation and unwind records.

```sh
p=research/work-items/RE-001-node115-group-removal-2dcc970
v=research/work-items/RE-001-node115-validator-removal-2dcabb0
for i in 1 2; do bash "$v/build.sh" work/group-$i; done
bash "$p/check.sh" work/group-1 work/group-2 >work/group-repeat.log
cmp "$p/offline.log" work/group-repeat.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

To regenerate, append `--write` to the check command and then run
`python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --register`
and `make catalogue`.
