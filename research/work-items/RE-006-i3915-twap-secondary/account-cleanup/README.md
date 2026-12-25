# RE-006 #3915 · TWAP account leaf unwind ownership

Orderbook, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 492594a123599964fc4a58b44e3705b12dc19d99. MIT. Static analysis.

## Evidence

The balance replay proved both directions of sibling repair. Which
value is owned on exceptional exit? Both leaf LSDAs at the frame
addresses in comparison.json cover +0x5c4, +0x5dd, +0xb45 and
+0xb6d from ELF VAs 0x4d25fe0 and 0x4d17e10. These calls share
landing pad +0xbc8. It saves rax and passes rsp+0xd0 at +0xbcb
(488dbc24d0000000). The call at +0xbd3 has its own action 1 to
+0xbe0, the panic-in-cleanup slot. Normal cleanup return restores
the saved exception argument and calls _Unwind_Resume at +0xbdb.
The sites arrays give start, length, pad, action and call offsets.
Changing the first pad to +0xbe0 preserves an instruction boundary
but changes the recovered sites in both controls.

The actual leaf object references drop_in_place for the account
key and nested Alt map tuple. Its two placed copies at 0x4c2d450
and 0x4c2c890 inspect +0x18 with neg and jno. Zero capacity skips
deallocation. Ordinary nonzero capacity is multiplied by 96 with
shl 5 and lea before the sdallocx tail jump. Signed minimum takes
the tree path, with a null root check at +0x17. At +0x96 both
call the same Alt dying_next at 0x51e11e0, repeating while the
stack result at +0x50 is nonzero. This connects the removed pair
to the inner order tree rather than the outer account cursor.

## Implementation and comparison

Two clean four-unit builds give 164/171 raw twice plus 906/938
for the shared cursor, 1,280/1,280 placed over three complete FDE
extents. All twelve PC32, PLT32 and GOTPCREL fields use destination
minus four minus field VA. No masks. Object and target bytes,
offsets, CIEs, FDEs and cursor LSDA are in comparison.json.
Every individual byte flip and each destination shift by eight
breaks equality. Seven host tests pass including nested.rs with
33 accounts and 31, 32, 33 or 129 orders each, repeated misses,
inner and outer demotion and surviving nonempty trees. These
fixtures exercise normal destruction only. Exceptional control
flow is static. Concrete type uniqueness, dynamic allocator behavior
and whole ELF remain open. Existing dependency windows overlap.
No registration or gate requested. Next compare the panic-in-cleanup
slot body and its data against the actual linked Rust dependency.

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
v=$D/account-cleanup
python3 -Bu "$v/cleanup.py"
t=$(mktemp -d work/repair3915.XXXX)
cp research/work-items/RE-006-node115-priority-range/crate/mymap.rs "$t"
cat "$D/secondary.rs" "$D/account-leaf/drain.rs" "$v/nested.rs" >"$t/tests.rs"
rustc +1.95.0 --edition 2024 --test "$t/tests.rs" -o "$t/tests"
"$t/tests" --test-threads=1
(cd "$v" && sha256sum -c MANIFEST.sha256)
~~~
