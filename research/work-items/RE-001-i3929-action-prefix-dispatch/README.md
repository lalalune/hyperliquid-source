# What changes when a tag-418 dispatcher has a sixteen-byte prefix?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [tracker inventory](../RE-001-node115-l1-tracker-drop/shapes.tsv) groups
four 37-byte entries under 0x2c91f80. The [placement replay](../RE-001-node115-placement-result-drop/README.md)
already covers 0x562d170. This replay checks the other three full bodies,
incoming calls and the two outgoing targets per entry.

In the prefixed group, a nonzero bit anywhere in the first sixteen bytes bypasses the tag load.
Only an all-zero prefix followed by a 16-bit value of 418 selects +24.
Both failed tests pass +16. The +24 destinations differ across all three
entries. The first two share +16 target 0x2c94f00. The third uses 0x5630000.

Two further 32-byte entries read a u16 at +0. They return for 419,
pass +8 for 418, and keep the original pointer otherwise. In particular
0x2c92f40 and 0x2c92600 reach exactly the same two callees, yet do
different work for tag 419. The prefix check at 0x2c92600 has no
return arm. With a zero prefix it forwards the tag address for 419.

The Rust model assumes readable initialized fields on the paths taken.
The unaligned u128 read models two machine loads. It does not establish
a Rust type, atomicity, the original build CPU or the callees' behavior.
Generic scheduling put the LEA first. With znver3 it falls between the
load and OR. No instruction reordering is allowed in the comparison.
Only the ten rel32 displacements vary. Their resolved destinations
must match the recorded function boundaries even under mutation.

Run python3 research/work-items/RE-001-i3929-action-prefix-dispatch/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two. Use -Ctarget-cpu=znver3.
[Records](records.json) show 145/175 raw, 135/135 fixed, 10 placements
and 175 mutations. No captured code runs.

## Evidence boundaries

Reference b4bf70bf4e, ELF virtual addresses, Capstone 5.0.7. The source
is the adjacent probe.rs. Before registration none of these five FDEs
overlapped the registry. The replay checks 16 direct call sites and adds
175 compared bytes to the dependency total. No component gate requested.

At 0x2c92600 +13, bytes 66 81 38 a2 01 compare the field through RAX.
At +20, 48 83 c7 18 moves the incoming argument on success. In contrast
0x2c92f40 +3 has 3d a3 01 00 00 74 10, branching to c3 at +26.
The comparison flips one bit at each byte in turn. A change must fail
either fixed-byte equality or destination resolution. Next, check the
callers' field initialization to constrain which tag values are live.
