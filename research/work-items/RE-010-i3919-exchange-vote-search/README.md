# RE-010 #3919 | Search in a pending global vote round

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Exchange caller, rust-alloc dependency. Static analysis only.
Reference fe2c24cc17. No acceptance gate changes.

## Which search does the vote code use?

The FDE at 0x24c7fa0..0x24c8151 covers the complete binary search
on a VecDeque of 304-byte rows. It returns the result variant in
RAX and the position in RDX. The caller's query is the first argument
to 0x24a8b30. The second argument points to the row's first byte.
This order matters even when the compared keys are equal.

The two calls at 0x28ac030 and 0x28ac28d in the round removal
0x28abef0..0x28ac489 pass stack offsets (664,424) and (392,152)
respectively for the deque and the query. Each tests AL bit 0 and
rejects positions at or above the length. Each adds the head, wraps
at capacity, multiplies by 0x130 and advances 0xf0 into the row.
The remaining 64 bytes agree with the pair of voter sets in the
[selection probe](../RE-010-i3919-exchange-margin-clone/README.md).
Their nominal types are inferred. This search alone fixes the stride
and the start of the compared key.

The E8/E9 scan also finds direct calls at 0x28b080d and 0x28b143d
in the selector 0x28b02b0..0x28b1aa9 and at 0x2dbb72d in
0x2dbb700..0x2dbba7b. This scan does not rule out indirect calls.
The first test at 0x24c7fb2 returns the empty insertion position
without reading a row. For a wrapped deque the comparison at
0x24c7fe2 tests the first element of the second slice. The two loops
use distinct comparison pairs. In 0x24a8b30..0x24a99a0 the unequal
tag path at +8 maps tags below 20 to 77 and subtracts 20 otherwise.
It compares the mapped stored tag in RCX to the query in RDX and
returns greater minus less via 0x24a90e2. The full ordering within
equal tags is outside this comparison.

## Complete compiled comparison

The independent MIT probe uses VecDeque::binary_search_by and an
opaque, non-inlined comparator. The saved object body is unplaced.
All five R_X86_64_PLT32 fields have addend -4, at offsets
67, 202, 238, 347 and 384. Binding the comparator to 0x24a8b30
with S+A-P is the only adjustment. The search has no other operands
to place, no vtable and no LSDA. The 24-byte CIE and 76-byte FDE
agree after placement of the CIE reference and initial PC.

| Range | Raw | Outside fields | Placed |
| --- | --- | --- | --- |
| 0x24c7fa0..0x24c8151 | 413/433 | 413/413 | 433/433 |

The equal-size FDE search found two additional copies outside the
five fields. All five calls in 0x4555d80 reach 0x452b0a0 and all
five in 0x57fa7e0 reach 0x57d5580. Neither is counted here. Swapping
query and stored arguments changes 19 bytes. Widening the group by
a word changes six stride bytes. Both controls preserve length and
all five operands. The checker rejects every single low-bit byte
flip, either extent change and each wrong symbol or addend.

## Reproduce from the repository root

```sh
p=research/work-items/RE-010-i3919-exchange-vote-search
python3 "$p/census.py" > work/vote-search.log
cmp work/vote-search.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x24c7fa0 --stop-address=0x24c8151 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x28abef0 --stop-address=0x28ac489 artifacts/node/115/hl-node
```

census.py runs rustc +1.95.0 --edition=2024 --crate-type=lib
--emit=obj -Copt-level=3 -Ccodegen-units=1 -Coverflow-checks=yes
search.rs -o search.o twice and once per negative control. The
--save mode archives bodies.bin and census.json. The comparison
uses the scan packet's pinned ELF and relocation reader. The opaque
comparator does not implement the node's action order. No claim is
made for the enclosing removal, selection, insertion or whole ELF.
