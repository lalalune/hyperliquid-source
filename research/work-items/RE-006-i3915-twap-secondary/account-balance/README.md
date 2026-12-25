# RE-006 #3915 · TWAP account sibling transfers

Orderbook, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d86a5fc0113a841cd0d699d2fb1e36bdc5f17f2a. MIT. Static only.

## Evidence

The account-leaf comparison stopped at the balancing calls. Starting
from the four relocation references in the compiled Alt leaf, both
0x4d25fe0 and 0x4d17e10 reach the same two compiled sections. In
each, +0x5c4 and +0x5dd pass one in esi (be01000000), while +0xb45
and +0xb6d use 5 minus rax (be050000004829c6). The first of each
pair borrows from the left. The second borrows from the right.

ELF VA 0x4c8e650..0x4c8e9fb loads the receiving node at context
+0x28, checks its u16 count at +0x246 plus the transfer against
12 at 0x4c8e675, then checks donor subtraction for borrow at
0x4c8e696. It writes the two counts at 0x4c8e69c and 0x4c8e6a9.
0x4c97c80..0x4c98092 reverses the roles of +0x18 and +0x28,
checking at 0x4c97ca1 and 0x4c97cba before both writes. This
supports capacity 11 and a repair target of five for valid tree
states. The literal assertions independently identify both sides.

## Implementation and comparison

Two builds give 876/939 and 990/1042 raw, both full FDE extents
equal after placing all 29 PC32 and GOTPCREL fields at destination
minus four minus field VA. No masks. comparison.json retains target
and object hex, differing offsets, call setups, CIEs, placed and raw
FDEs, six distinct literal strings, seven Location records and their
path plus dynamic slot checks. Each individual byte flip and each
destination shift by eight breaks equality. Host tests include six
251-account drain orders, misses and the 32-account boundary.
Internal branch coverage is unmeasured. No duplicate rust-alloc
registration or gate requested. Dynamic library bodies and whole
ELF remain unresolved. Next trace the leaf exception cleanup pair.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3,
pyelftools 0.32, Capstone 5.0.7 and rustc 1.95.0. The object build
uses the pinned secondary.rs and priority-range mymap.rs via
cursor-layout/cursor.py. Exact ThinLTO flags in comparison.json.
No Cargo graph or final link. Only reconstructed host tests execute.
Use --write to regenerate comparison.json.

~~~sh
D=research/work-items/RE-006-i3915-twap-secondary
mkdir -p work
export PYTHONPATH=work/elf3915:$D/ring-call-closure:$D/removal-unwind:$D/demotion-thin:$D/cursor-layout:$D/account-tree:$D/account-root:$D/account-leaf:$D/account-balance
v=$D/account-balance
python3 -Bu "$v/balance.py"
t=$(mktemp -d work/repair3915.XXXX)
cp research/work-items/RE-006-node115-priority-range/crate/mymap.rs "$t"
cat "$D/secondary.rs" "$D/account-leaf/drain.rs" >"$t/tests.rs"
rustc +1.95.0 --edition 2024 --test "$t/tests.rs" -o "$t/tests"
"$t/tests" --test-threads=1
(cd "$v" && sha256sum -c MANIFEST.sha256)
~~~
