# RE-008 · #3926 · Which cleanup owns the server field at +0x818?

Consensus, Linux x86-64 node #115. ELF VAs in `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e63905d80d. One composite destructor at two separately
validated extents, plus a Rust core slice specialization. No gate request.

## Evidence

Both server FDEs reference a Location for `node/src/consensus/server.rs`
at 217:45. Each calls a 1,604-byte cleanup. In each cleanup two
direct calls pass the address at rbx+0x818. The [log](offline.log) records
the argument loads, call bytes, FDE extents and destination checks.

| Server call | Cleanup FDE (end exclusive) | Calls on +0x818 | Target | Certificate release |
|---|---|---|---|---|
| 0x2af3d60 | 0x2a95520..0x2a95b64 | 0x2a95677, 0x2a95a66 | 0x2ab8580 | 0x2ab37b0 |
| 0x2cbf0d8 | 0x2c83b40..0x2c84184 | 0x2c83c97, 0x2c84086 | 0x2c9c8e0 | 0x2c98b20 |

A first word of H = 2^63 sends the field at +8 to 0x24762d0. The other
arm releases two slices at 0x24acd80 and frees nonzero capacity scaled
by 248. The unwind path also releases the second slice. Both paths test
the word at +32 against H+1 before releasing that field. On normal exit
the release is a tail jump. Each copy uses its own certificate destination
on both normal and exceptional exits.

The [Rust probe](votes.rs) models a ring-or-tree map followed by an
optional timeout certificate. Names are inferred. The layout reuses
[batch 18](../RE-008-node115-consensus-identity-batch-18/source/messages.rs).
The 224-byte value has a nested map and 192 opaque bytes. Its tuple
with a 20-byte key is 248 bytes. A transparent wrapper keeps the
optional release out of line and drops its field once. The target tree
helper scales by 224 at +0xc4 and calls 0x244f590 twice. The slice helper
scales by 248 at +0x57. It and both certificate helpers call 0x2448aa0,
the iterator step examined in the [certificate packet](../RE-008-node115-listener-certificates/README.md).
Both certificate functions also scale by 104 at +0xd4. These constraints
support the model but leave the exact types and contents open.

## Comparison

| Whole FDE | Raw equal | Outside RELA | Placed equal |
|---|---:|---:|---:|
| 0x2ab8580..0x2ab86a6 | 250/294 | 250/250 | 294/294 |
| 0x2c9c8e0..0x2c9ca06 | 250/294 | 250/250 | 294/294 |
| 0x24acd80..0x24aceb7 | 291/311 | 291/291 | 311/311 |

[Records](census.json) reference [unmodified object functions](bodies.bin)
at offset zero for both copies and 294 for the slice. The comparisons
mask only the eleven (slice, five) four-byte PLT32
and GOTPCREL fields. The checker verifies symbols, addends and target
destinations, then applies S + A − P to a copy. The two RELATIVE slots
bind sized deallocation and panic in cleanup. The unwind PLT import is
checked. The CIE comparison excludes the personality reference. FDE range,
augmentation length and CFI agree after ignoring trailing zero padding.
The LSDA bytes agree in full.

Placement tests a proposed assignment. In the first probe three nested functions have
unequal extents. Tree cleanup compiles to 201 bytes versus 1,065,
slice cleanup to 119 versus 311, and the certificate wrapper to 60
versus 272. A [separate build](slice.rs)
of the same slice symbol exposes the nested map iterator to another user.
It reproduces the entire slice loop, including calls to 0x2448aa0 and
the 171-byte element cleanup at 0x24ac460 on unwind. Both callees have
existing coverage and receive no credit. The slice is allocated to
rust-core. No joint link, full caller match, indirect call closure,
vtable proof or whole-ELF placement is claimed. Can the tree release
also retain its out-of-line iterator while inlining value cleanup?

## Reproduce

Linux x86-64, rustc and Cargo 1.95.0, Python 3.12 and pyelftools 0.33.
[Build script](build.sh) uses locked offline Links dependencies, ThinLTO,
overflow checks, opt-level 3, two codegen units for messages and one for
the probe. Import and inline thresholds are 100. Two builds must agree.
An inline threshold of 225 yields 471 bytes for the composite.
The slice uses two units with inline threshold 225 and import limit
100. One unit instead yields 937 bytes. The checker rejects swapped
certificate tail destinations, one-byte truncation and extension, and a
one-bit mutation at every byte of all three target functions. The server Links
packet supplies frame parsing and comparison. Neither probe nor captured node runs.

```sh
d=research/work-items/RE-008-node115-server-votes
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" >work/server-votes.log
cmp "$d/offline.log" work/server-votes.log
```
