# RE-001 #3929 — Cleanup of the remaining list after an unwind

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f8b2d5e869. Dependency rust-core. Info API allocation follows
RE-001-node115-seven-component-closure/members.tsv at 0x2e4bdc0.
Only the guard gets comparison credit. Coordinates are ELF VAs.

## Observations

The 80-byte Rayon ListVecFolder completion at 0x229b990 calls
0x2e4bdc0 at 0x229ba71. check.py rechecks that caller against
RE-002-rayon-list-complete and its LinkedList Drop relocation. The
parent calls 0x2315b70 at 0x2e4be34. Its cleanup calls 0x2df1660
at 0x2e4be90 and resumes unwinding at 0x2e4be98.

The guard spans [0x2df1660,0x2df1721), LSDA 0x2854ac. It removes
the head, repairs the successor's back link or clears the tail,
and decrements the length. The node holds a vector followed by two
links at +24 and +32. Normal and exceptional deallocation use the
same 80-byte multiplier and 40-byte node size. The compiler emits
drop_in_place of the LinkedList DropGuard with a vector of Entry.
Its call at +100 reaches the same element cleanup as the parent,
taking the vector pointer and length. Three GOTPCREL fields (+19,
+165, +181) identify 0x64df4a0. Two PLT32 fields (+101,+189)
identify 0x2315b70 and _Unwind_Resume PLT 0x63f0a50 respectively.
All are four bytes with addend -4. Destinations are observations.

## Checks and limits

Two object builds agree on 173/193 raw bytes and 173/173 outside
relocations. CIE, range, CFA and exception table compare equal with
tools/unwind_compare_115.py. comparison.json retains compiler fields,
bytes and negative results. The checker rejects single-bit changes at
every byte offset, including the five destinations, a one-byte shorter
FDE and an 88-byte element model whose guard is 185 bytes.

The element layout is inferred. The rebuilt vector drop is 378 bytes
against 379 at 0x2315b70. The rebuilt parent is 226 against 227,
ending with a direct panic_in_cleanup call where the node uses GOT
0x64df4c0. Both remain uncredited. ThinLTO with 16 CGUs gave a
188-byte guard passing the vector by reference. Fat LTO supplies the
comparison, without a claim about node-wide flags, nominal row types,
allocator, data, helpers or any acceptance gate. Next test whether
the parent can reproduce the indirect panic call with ThinLTO.

## Reproduce

Run in the repository root on Linux x86-64 with rustc 1.95.0
(59807616e). The standard-library probe combines the MIT row model
from RE-002-rayon-list-complete with the allocator declarations from
RE-001-node115-foundation-smallmap-result-drops. No Cargo dependencies.
Object compilation only, optimization level 3, checked arithmetic,
16 codegen units and fat LTO. No captured binary runs.

```sh
d=research/work-items/RE-001-node115-list-guard
bash "$d/build.sh" work/listguard-a
bash "$d/build.sh" work/listguard-b
python3 "$d/check.py" work/listguard-a work/listguard-b | diff -u "$d/offline.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

For registration append `--register` to check.py's arguments and
run `make catalogue`.
