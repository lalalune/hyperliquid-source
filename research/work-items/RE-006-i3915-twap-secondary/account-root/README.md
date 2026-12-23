# RE-006 #3915 · TWAP account tree root contraction

Orderbook, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 13f49ecdace19c6a01e2a714a252d96864eaa821. MIT. Static only.

## Evidence and results

The account-ring packet stopped at two occupied tree calls. The catalogue
already counts representative rust-alloc bodies. This replay links both
actual caller chains to the nested secondary map build from secondary.rs
and priority-range mymap.rs. The same Alt specialization can explain both
paths. The second path's concrete type remains unknown.

| Caller VA + 0x17 | remove_kv VA | tracking VA | leaf destination |
|---|---|---|---|
| 0x4da8570 | 0x51f4fe0 | 0x4d37400 | 0x4d25fe0 |
| 0x4da8440 | 0x51f50f0 | 0x4d32190 | 0x4d17e10 |

Each 267-byte FDE calls tracking at +0x1f. Each 783-byte tracking
FDE calls its leaf helper at +0x123 and +0x26d. comparison.json retains
full ELF VA extents, object and target hex, caller bytes and fields.
At 0x51f5030 the map length decrement 48ff4810 precedes the flag
test 807c240f01. When true, after checking root and height, the code
promotes child zero (+0x248), decreases height, clears the child's
parent (+0x160) and frees 0x2a8 bytes through 0x64df4a0. This is a
tree height change independent of the hybrid ring threshold.

## Implementation and comparison

Two clean builds give 227/267 and 775/783 raw per path, 2,004/2,100
total, 2,100/2,100 after placement. No masks. Each of 24 PC32,
PLT32 or GOTPCREL fields receives destination minus field VA minus four.
Every byte flip and each destination shifted by eight fails equality.
The 16-unit exploratory build differed at root +247 (tuple pointer
rsp+0x10, drop glue reads +24). Four units pass the map at rsp+0x28
directly as observed at 0x51f50d3. Both root CIEs, FDEs and LSDAs
match after placement. Tracking has no LSDA and its unwind bytes
remain unchecked. Panic message and two raw Location records match.
Six RELATIVE bindings include both paths found verbatim in the build
and four runtime slots. Object path pointer relocations, cleanup body
identity, dynamic implementations, vtables and whole ELF remain open.
No new registration or gate. Next compare leaf balancing and flag writes.

## Reproduce

Repository root, Linux x86-64, pyelftools 0.32 and Capstone 5.0.7.
Rustc 1.95.0, edition 2024, four units, ThinLTO, -O, overflow checks,
v0, save-temps, object only. Exact flags in comparison.json. Source
hashes checked by cursor.build. No Cargo or captured execution.
Only host tests run. Use --write to regenerate comparison.json.

~~~sh
d=research/work-items/RE-006-i3915-twap-secondary
u=$d/account-root
mkdir -p work
export PYTHONPATH=work/elf3915:$d/ring-call-closure:$d/removal-unwind:$d/demotion-thin:$d/cursor-layout:$d/account-tree:$d/account-ring
python3 -Bu "$u/roots.py"
t=$(mktemp -d work/root.XXXX); cp research/work-items/RE-006-node115-priority-range/crate/mymap.rs "$t"; cat $d/secondary.rs $d/account-tree/*.rs >"$t/tests.rs"; rustc +1.95.0 --edition 2024 --test "$t/tests.rs" -o "$t/tests" && "$t/tests" --test-threads=1
(cd "$u" && sha256sum -c MANIFEST.sha256)
~~~
