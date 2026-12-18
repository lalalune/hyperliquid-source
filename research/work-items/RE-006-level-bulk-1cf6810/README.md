# RE-006 #3915 · Level promotion bulk insertion

Orderbook, Linux x86-64 node #115, ELF VAs in `artifacts/node/115/hl-node`.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 3059dbfeea. Static comparison of four rust-alloc dependencies.
No first-party byte credit or gate request.

## Evidence

The [bulk layout study](../RE-001-i11390-r6w07-btree-bulk-layout/README.md)
found four equal-length FDEs with a 136-byte input stride but no matching
build. These are the remaining bulk calls in the [level conversions](../RE-006-level-conversion-2343820/README.md)
and [wave 6](../RE-006-i3915-orderbook-vecdeque-btree-wave6/README.md).
The verifier checks entry +0x196, promotion +0xec and another direct
caller +0xd6 for each function. The last column is the call destination
at +0xa60 on the exception path.

| Entry | Promotion | Other caller | Bulk VA [start, end) | FDE | LSDA | Dedup drop |
| --- | --- | --- | --- | --- | --- | --- |
| 0x2db9e30 | 0x23aee20 | 0x23b8000 | [0x1d33ec0, 0x1d34935) | 0x10ad000 | 0x1c5ef4 | 0x1c5b080 |
| 0x2db1040 | 0x23b41d0 | 0x23b1c90 | [0x1cf6810, 0x1cf7285) | 0x10aac40 | 0x1c421c | 0x1c5b620 |
| 0x4dc42f0 | 0x5153d20 | 0x5162470 | [0x4ccc300, 0x4cccd75) | 0x12ef4dc | 0x372a68 | 0x4c30780 |
| 0x4dc52b0 | 0x515c470 | 0x5166bc0 | [0x4cf8060, 0x4cf8ad5) | 0x12f0e18 | 0x373e28 | 0x4c30ba0 |

At +0x135 and +0x25b the first value word is compared with 3 and 2.
The implementation reproduces these states with nested optional values.
At +0x265..+0x26a unequal qword keys skip the duplicate cleanup.
On equality, the prior row's compact priority map frees 24 bytes per
allocated slot (+0x27e..+0x28f), or the tree path calls dying_next
(+0x31b). The second ring frees 32 bytes per slot (+0x334..+0x340).
This supports a last-value-wins iterator. Duplicate input need not be
reachable through an already unique orderbook.

At +0x436..+0x43a, 10 existing entries leave room, 11 or more take
the full branch. The leaf request (+0x5ce) is 16 + 11 × 136 = 1,512.
Twelve child pointers add 96 to reach the internal allocation of
1,608 (+0x56b). The observations apply to all four extents.

## Implementation and comparison

[verify.py](verify.py) builds the MIT [priority range probe](../RE-006-node115-priority-range/crate/roots.rs)
with the priority map declared before the ring for destruction. The
compiler still puts the ring at +0x30 and map at +0x50 in the 128-byte
value. The reverse declaration yields bulk functions of 1,738 and
1,991 bytes. Sixteen codegen units give 3,265 bytes for the large
specialization. Three and eight units each reproduce all four bodies twice. This is
one layout witness. Key equality cannot determine signedness and
codegen units are probe parameters. The earlier single-crate nested
probe gave 2,793 bytes with an out-of-line iterator step.

Build an rlib and a ThinLTO static library with the existing
[allocation probe](../RE-002-node115-alloc-ring-row-units/probe.rs)
and an exported function retaining the original entry points. No final
executable or Cargo graph. External allocator declarations are for object
generation only. Rust 1.95.0, edition 2024, opt-level 3, overflow checks
enabled. [windows.json](windows.json) preserves source digests, the
unlinked object body, symbols, RELA records, data, CIE, FDE, LSDA,
per-target bindings and difference offsets. [bodies.bin](bodies.bin)
holds the placed compiler bodies in table order.

* Zero of four raw-equal before placement. Respectively 110, 109, 110
  and 110 bytes differ. Four disjoint 2,677-byte bodies match exactly
  after 28 S+A-P placements apiece, 10,708 bytes total, no masks.
* Direct helper assignments use registered foundation candidates and
  the checked resume stub. GOT calls use unique RELATIVE slots and the
  memcpy GLOB_DAT slot. The two messages and three panic Locations
  are checked against compiler data, including the relocated node.rs
  path. Addresses and twin choices are taken from #115. These checks
  do not independently predict linker placement.
* CFI programs and exception tables agree. Resolve PC, CIE, LSDA and
  personality separately. [offline.log](offline.log) includes boundary
  checks, truncated body, bit flips in code and every placed operand,
  wrong twin destructor, CFI, LSDA, message, location and path controls.

## Direct helper check

Each build refers to five distinct local helper symbols, with the
Level destructor used twice. Resolve each symbol in
the compiler objects and compare to its bound FDE, counting shared
targets once. On these **12 already registered** helper extents only,
mask each compiler relocation's four bytes and record its target
destination. Edges to symbols also named by bulk_push must agree with
its bindings. No extra registrations or helper unwind claims.

In each build eleven agree outside the fields. The 198-byte vector
iterator cleanups explain the split. Eight units agree with 0x28230c0
but differ at offsets 0x29 through 0x2f of 0x59ce610. Three units flip
that result, agreeing with 0x59ce610 and missing those same seven bytes
at 0x28230c0. The bulk_push text stays identical. At 0x59ce610 #115 adds 8
to rdi before incrementing r12. At 0x28230c0 and with eight units the
increment precedes four padding bytes instead. This fits forwarding
a pointer to the value versus a pointer to the pair. It prevents
claiming a single transitive match for both families. The target
destinations and residual offsets are in the helpers array. The raw
compiler bytes and masks are in object.helpers. The three_units
record preserves the second build and its separate helper results.

## Reproduce

From the repository root, Linux x86-64, rustc 1.95.0, Capstone 5.0.7,
pyelftools 0.33. Only independent Rust objects are compiled. No captured
execution. Use `--write` for initial generation. Default replay checks
saved bytes. Registration uses the shared orderbook registrar with the
index indentation adapter from the collector packet.

```sh
p=research/work-items/RE-006-level-bulk-1cf6810
python3 -B "$p/verify.py" --rebuild >work/bulk.log
cmp work/bulk.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --register
make catalogue
make verify catalogue-check
```

No changes to previous masks. No transitive callee, runtime import,
nominal type, whole data/vtable, caller or ELF identity claim. Next
compare the demotion cleanup at 0x2480ed0 with the same drop ordering.
