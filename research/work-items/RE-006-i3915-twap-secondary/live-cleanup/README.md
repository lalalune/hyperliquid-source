# RE-006 #3915 · Destruction of the last live TWAP map

Orderbook, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 094b568c5bef2108e9023ec4404817bcd19fcde1. MIT. Static comparison.

## Evidence

The live-tree packet stopped at three cleanup targets. Both searches
at ELF VAs 0x51d8f30 and 0x51d8a70 protect +0x214 for 40 bytes.
The LSDA sends this interval to +0x23e. There 4889c3488d7c2468
saves the exception and passes rsp+104. At +0x246 the call reaches
0x51b9ea0. Its own failure pad is +0x253. The two leaf FDEs at
0x4d21e20 and 0x4d2a110 instead protect the sibling transfer calls
and late repairs with pad +0xbc8, passing rsp+208 via
4889c3488dbc24d0000000. Calls at +0xbd3 reach 0x4c2cfe0 and
0x4c2c7f0 respectively. A nested failure goes to +0xbe0.

The latter two destructors load the map in the account tuple at
+24. The search destructor takes the map directly. All three use
486bf070 for the ring allocation stride and call 0x51e78c0 at
+0x86, looping on 48837c24500075ed. The cursor selects sizes
0x4e0 and 0x540 for deallocation. The allocator slot 0x64df4a0
has RELATIVE addend 0x635de30. These observations support the Live
layout. They do not identify the original Rust type names.

## Implementation and comparison

The live-tree four-unit ThinLTO build supplies the tuple destructors
and a 171-byte local map clone, retained in comparison.json against
the 155-byte target. Exposing a second occupied-entry caller in
glue.rs makes a separate definition of the same map destructor
available. This probe is a compilation context only. The actual
search caller still comes from live-tree. No truncation or padding.

Two clean builds agree. Each destructor matches 148/155 bytes raw
and 155/155 after placement. The shared cursor matches 906/938 raw
and 938/938 placed. The four complete FDE ranges give 1350/1403
raw and 1403/1403 placed. All 14 actual GOTPCREL, PLT32 and PC32
fields use destination minus four minus field VA. No masks. Every
individual byte flip and each destination shift by eight breaks
equality. All CIEs, placed FDEs and the cursor LSDA agree. See
comparison.json for hex, deltas, bounds and operands, offline.log
for the two builds and tests.log for the host fixture.

The host fixture counts System allocator releases during drop of
empty and seven-slot rings and both map and tuple trees of sizes
0, 1, 11 and 12. On the twelfth insertion two leaf releases and
one internal release replace one leaf release. Seven tests passed.
No target execution, forced unwind or final link. Allocator body,
original linker selection and whole ELF remain open. The catalogue
already covers the three nested-map-drop bodies and w20 cursor as
dependencies. No new window or gate requested. Next check the
tracking dispatchers' unwind state at both leaf calls.

## Reproduce

Repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.32 and rustc 1.95.0. cursor.build pins secondary.rs
and priority-range mymap.rs. Both object builds use the flags in
comparison.json. Add --write to regenerate it. Only the host tests
execute. No Cargo dependencies or network.

~~~sh
set -eo pipefail
d=research/work-items/RE-006-i3915-twap-secondary; export PYTHONPATH=work/elf3915:$d/ring-call-closure:$d/removal-unwind:$d/demotion-thin:$d/cursor-layout:$d/account-tree:$d/account-ring:$d/account-root:$d/account-leaf:$d/account-balance:$d/account-cleanup:$d/cursor-panic:$d/live-tree
u=$d/live-cleanup
python3 -Bu "$u/cleanup_live.py"
t=$(mktemp -d work/layout3915.XXXX)
cp research/work-items/RE-006-node115-priority-range/crate/mymap.rs "$t"
cat "$d/secondary.rs" "$d/live-tree/live.rs" "$u/layout.rs" >"$t/tests.rs"
rustc +1.95.0 --edition 2024 --test "$t/tests.rs" -o "$t/tests"
"$t/tests" --test-threads=1
(cd "$u" && sha256sum -c MANIFEST.sha256)
~~~
