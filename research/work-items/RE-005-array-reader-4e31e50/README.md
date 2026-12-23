# RE-005 #3912 · FixedBytes array reader at 0x4e31e50

Action-wire dependency, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9a1f0124fd with the [paired extension build](../RE-005-ext-length-4e333d0/).
Does the ordinary MessagePack array branch reconstruct independently
of the shorter extension sequence reader?

## Evidence

All coordinates are ELF VAs. The call e807993c00 at 0x4a68544 in
[0x4a683a0, 0x4a68baa) reaches [0x4e31e50, 0x4e3218c). Compare the
complete FDE with the full Rust visit_seq symbol. The 32-byte type
is inferred from the loop, the size-specific length helper and the
[calling adapter](../RE-005-i3912-action-wire-ownership-evm-newtype/).
This specialization may serve other callers.

A library target forces a separate u8 reader instantiation using the
same rmp-serde input. Without this library the visitor uses direct
numeric calls and has 821 bytes. With it the first GOT load at +58
and the call field at +612 both use 0x64dfea8. The first load supplies
the indirect loop call at +204. This is consistent with a shared
numeric reader. It does not identify the original crate layout.

The loop reads up to 32 bytes and tests for an extra element. Its two
length errors share 0x4e32f00. The EOF references at +338 and +436
select 0x6497718. The replay checks the 24-byte descriptor including
length 27, metadata 37 and the pointer to `failed to fill whole buffer`.
At +714 the switch uses all seven offsets in the table at 0x91775c.
The replay checks the compiler's section references and PC32 addends.
Two entries lead to I/O cleanup, three to the common return and two
to string cleanup. The [census](census.json) lists the exact offsets,
destinations and hashes.

## How the reader describes the input

The two array builds also reproduce all ten comparisons in the
[extension packet](../RE-005-ext-length-4e333d0/). In the local
1983-byte any_inner, the array call uses displacement +418. Its
siblings at +300 and +1623 are the map and newtype visitors. The
corresponding target fields are +421, +302 and +1627. This identifies
a shared visitor type without assuming the whole caller matches.

The map error at [0x4e211c0, 0x4e21230) and newtype error at
[0x4e1ed20, 0x4e1ed90) differ in the compiled objects only at +12,
where the unexpected-input tags are 11 and 9. Both use the invalid
type template at 0x44f07a. At +30 each body references 0x649d060.
The vtable has no destructor, size zero and alignment one. Its +24
entry points to [0x4e396d0, 0x4e3971b). The object relocations also
reach a single Expected formatter. Its operands include 32 at
0x459340, 64 at 0x459bd0 and the full template at 0x43ba15. They
describe 32 bytes as a hex string of length 64, an array of u8,
or raw bytes. This is independent evidence of the width. It does
not prove the hex decoder accepts exactly that language.

The three supporting bodies are already registered. The map,
newtype and formatter comparisons have 93, 94 and 55 raw-equal
bytes and 92, 92 and 55 equal fixed bytes respectively. Each has
five four-byte relocations with addend -4. The log records every
destination, 5, 5 and 3 equal CFI rows and no LSDA. The same length
and code mutation controls apply. The shared formatting routines
behind the indirect calls remain outside these comparisons.

## Comparison and limits

One dependency window, zero raw-equal bodies, one relocation-qualified
body. Two clean builds give 786/828 raw and 780/780 fixed bytes.
All 12 fields are four-byte PC32, PLT32 or GOTPCREL with addend -4.
Every one-bit-per-byte mutation in the code and table fails, as do
both one-byte length changes. The [log](offline.log) records the
16 equal CFI rows and raw-equal 40-byte, five-site LSDA.

The local length helper, I/O and Result drops and panic helper match
outside relocations. The numeric reader is 870 bytes against 868
at 0x14bae70. The replay checks the separate registered 868-byte
witness. This does not close the local callee mismatch. The parent
reader, nested relocations, allocator, runtime error vtables and
full linked layout remain open. Next isolate the two-byte difference
in the numeric reader. No first-party credit or gate change.

## Reproduce

From the checkout root, Linux x86-64, rustc 1.95.0, checked release
ThinLTO with four final units, locked offline RE-010 harness,
Python 3.12, Capstone 5.0.7, pyelftools 0.33 and GNU readelf 2.42.
Only static comparisons are performed.

```bash
set -eu
export CARGO_BUILD_JOBS=5
p=research/work-items/RE-005-array-reader-4e31e50
for tag in a b; do bash "$p/build.sh" work/array87$tag; done
e=research/work-items/RE-005-ext-length-4e333d0
bash "$e/build.sh" work/full87a
bash "$e/build.sh" work/full87control control
python3 -B "$e/replay.py" work/array87{a,b} work/full87control >work/array87joint.log
diff -u "$e/offline.log" work/array87joint.log
python3 -B "$p/census.py" work/array87{a,b} work/full87a >work/array87.log
diff -u "$p/offline.log" work/array87.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

Append --write and --register to the census invocation to regenerate
the evidence and register the window, then run make catalogue.
