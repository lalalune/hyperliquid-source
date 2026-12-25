# RE-006 #3915 · TWAP leaf removal and root notification

Orderbook, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d49edcdfbe9c4b28717980aa19e166d078a4feea. MIT. Static analysis.

## Evidence

account-root ended at four calls. At both +0x123 and +0x26d,
0x4d37400 calls 0x4d25fe0 and 0x4d32190 calls 0x4d17e10.
The 3,046-byte leaf FDEs have the same Rust Alt map body after
placement, including distinct cleanup calls to 0x4c2d450 and
0x4c2c890 at +3027. The existing catalogue records a four-byte gap
at +3028 for 0x4d25fe0. This comparison binds that field in context.
No duplicate registration or gate requested.

At 0x4d260a9 the new count is stored at node +0x246. The unsigned
compare and ja at 0x4d260b5 (664183f9040f871b050000) skip repair
for five or more. Otherwise the parent is checked. With a left sibling
the combined count including the separator is compared against 12
at 0x4d26139. The two balancing destinations are bulk_steal_left
0x4c8e650 and bulk_steal_right 0x4c97c80, each referenced twice.
At +0xb2d (0x4d26b0d and 0x4d1893d) c60001 writes the contraction
flag tested by the occupied wrapper. The small-tree ring conversion
is outside this helper.

## Implementation and comparison

Two clean builds of secondary.rs and priority-range mymap.rs through
account-root give 2,918/3,046 raw per function and 6,092/6,092 placed.
No masks. comparison.json preserves ELF VA frames, target/object hex,
fields, differences and unwind records. All 64 PC32, PLT32 and
GOTPCREL fields use destination minus four minus field VA. Every
single-byte flip and each destination shift by eight breaks equality.
Both 84-byte FDEs, CIEs and 48-byte LSDAs match after placement.
Four assertion strings and four Location records match. The latter
have absolute object relocations to the 91-byte node.rs path with a
trailing object NUL outside the path and target RELATIVE bindings to
0x4344f8. Six other slots cover memcpy, memmove, free and panic calls.

The host test drains 251 accounts in six permutations, testing a missing
order before each delete and checking all surviving keys and values
against a vector. Representation follows the 32-account boundary.
These tests do not observe internal branch counts. The second concrete
type, dynamic implementations, cleanup bodies, vtables and whole ELF
remain open. Next compare the two bulk steal helpers.

## Reproduce

Repository root on Linux x86-64. Rustc 1.95.0, edition 2024, -O,
four units, ThinLTO, overflow checks, v0, save-temps, object only.
Flags in comparison.json, versions in offline.log. No Cargo, final
node link or captured execution. Only host tests run. Use --write
to regenerate comparison.json.

~~~sh
d=research/work-items/RE-006-i3915-twap-secondary
v=$d/account-leaf
mkdir -p work
export PYTHONPATH=work/elf3915:$d/ring-call-closure:$d/removal-unwind:$d/demotion-thin:$d/cursor-layout:$d/account-tree:$d/account-root
python3 -Bu "$v/leaves.py"
t=$(mktemp -d work/leaf.XXXX); cp research/work-items/RE-006-node115-priority-range/crate/mymap.rs "$t"; cat $d/secondary.rs $v/drain.rs >"$t/tests.rs"; rustc +1.95.0 --edition 2024 --test "$t/tests.rs" -o "$t/tests" && "$t/tests" --test-threads=1
(cd "$v" && sha256sum -c MANIFEST.sha256)
~~~
