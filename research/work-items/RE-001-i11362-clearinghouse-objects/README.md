# RE-001 #11362 · Clearinghouse clone graph and in-memory tier ownership

Can one Rust build connect the 0x510-byte clearinghouse rows to the
nested tables actually copied by the vector clone? This follows
[the row identification](../RE-001-i11362-clearinghouse-clone/README.md)
and [the Oracle fields](../RE-001-i11362-clearinghouse-oracle/README.md)
at `a448133016a061c32f2a20aee4e797bba19412cd`. The exchange harness
inputs are the same on `bdf0209e0`. Component risk, with library
specializations in the call graph. All addresses are ELF VAs of Linux
x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**The parent remains unmatched.** Rust produces 9,996 bytes against
10,271 at 0x5b45e30..0x5b4864f. The ordered direct calls propose
child comparisons. Of 84 local call sites, 77 point to agreeing
sections under this pairing. The 61 agreeing local symbols cover
58 distinct functions and 36,095 bytes. The additional direct call
to `_Unwind_Resume` is checked separately.

## The two layout corrections

The [exchange probe](../RE-010-node115-exchange-state-clones/README.md)
uses a 56-byte row containing a vector of 16-byte tiers. Here the
in-memory clone, including its tree and queue paths, instead reads a
64-byte table with a second map at +24 and collateral token at +56.
Each tier value has 32 bytes. The preceding key for a flat tier row
adds eight. The [load fold](../RE-007-i3916-risk-tier-links-37c0740/README.md)
explains the successor field and the
[tier probe](../RE-001-tier-clone-3921d90/README.md) supplies a typed
representation for that copy. The wire codec and earlier probes are unchanged.

The other change is declaration order inside `MedianStreamTracker`.
The named record is values, median and bucket. Reading +48 before
the 16 bytes at +32 reproduces the stores at +0x1ae..+0x1c3 and
+0x474..+0x489 of 0x52363f0. Both orders pass the same Rust layout
assertions. Only the new order agrees on the child instructions.

| Function | Role | Earlier control length | New length / target | Raw equal | Fixed equal |
|---|---|---:|---:|---:|---:|
| 0x520e5f0 | Margin table subtree | 2,090 | 2,025 / 2,025 | 1,842 | 1,837 |
| 0x5b136d0 | Outer tier map release | 108 | 110 / 110 | 93 | 90 |
| 0x5b1c7a0 | PerpMeta release | 284 | 286 / 286 | 254 | 246 |
| 0x52363f0 | Median tracker subtree | 1,708 | 1,708 / 1,708 | 1,556 | 1,552 |
| 0x5221270 | Tier subtree | — | 1,037 / 1,037 | 939 | 937 |

[The controlled builds](controls.json) retain exactly the same
9,996 parent bytes in each case. Reverting the table type changes
four direct call targets' compiler bodies. Reverting the median order
changes only the median subtree, with the same frame but 35 positions
different outside relocations. Removing owned-iterator consumers changes
the bodies for fifteen direct calls. The controls use the current
harness with one change at a time. No original packet is replaced.

## Where the proof stops

`objects.bin` and [objects.json](objects.json) contain 191 complete
compiler sections, their boundaries, all RELA fields, data descriptors,
symbols and frame records. The Rust-only build follows local PLT32
references in deterministic breadth-first order. Separate definitions
with the same demangled name keep their own section IDs.

The two parent extents preclude an aligned comparison. The
[report](comparison.json) pairs the direct calls by ordinal, then
descends only through complete child bodies that agree at every
fixed position and have equal unwind data. A finding identifies a
compiler section and a linked address. Every direct edge from a
matched section is resolved at its own operand site. The comparison
also checks RIP-relative loads, immutable data, the two libc imports,
relative allocator and panic bindings, the resume PLT and the linked
CIE, call-frame and exception records through the repository's unwind
reader. The placement fields of a linked FDE are retained separately.
No field is filled. Multiple types sharing one address, or one
symbol with several linked copies, remain separate pairings.

At depths one through four, 169 proposed pairs involve 167 compiler
symbols and 148 linked addresses. Of the distinct addresses, 103
agree on the fixed bytes and frame, 25 differ in size, 18 have fixed
byte differences and two differ in the CFA program. Counting each
agreeing address once gives 50,285 bytes, 46,383 equal raw, 45,981
equal outside 1,076 compiler fields and 471 LSDA sites.

The seven unresolved direct children are queues 0x582d300, 0x583e3c0,
0x58579d0 and 0x58383c0, index maps 0x4ed2020 and 0x4ed18a0 and the
reference Oracle release 0x5b26130. The tier queue under 0x520e5f0
also differs at 1,069 versus 920 bytes. The branch combination, field
types, declarations, consumer set and codegen partition remain
inferences. Equal helper code does not prove a unique Rust type or an
independent rebuild of the parent. All 103 agreeing helper addresses
are already in the registry. No window or acceptance gate changes.

## Independent data check

[margin_replay.py](margin_replay.py) starts with the repository's
synthetic checkpoint and uses the offline instruction interpreter.
It exercises 1, 64 and 65 outer entries, wrapped flat buffers at both
levels, a tree under a leaf and another under an internal record.
The outer queue stride is 72, the outer leaf and root occupy 760 and
856 bytes. Inner rows have stride 40 with 456-byte leaves and 552-byte
roots. The probe checks parent and child links, all active successors,
keys, descriptions, collateral tokens, deductions and leverage bytes.

Each generation owns 287 allocations beneath the table maps. The
second copy cannot read the original live heap blocks. Sharing an
equal sibling description, changing one successor or changing one
deduction is rejected. [native.rs](native.rs) clones the same logical
tables with the typed Rust declarations and changes the original
before dropping it. Both projections agree on all 13,291 bytes.
This synthetic shape check leaves the surrounding exchange actions,
allocation failures, cleanup paths and the dormant folded iterator
unmeasured. Follow-up work should isolate the remaining queue folds.

## Reproduce

Use Linux x86-64 with Python 3.12, Rust 1.95.0 and the repository's
pinned dependencies present. Run from the root without networking.
The first command group uses no node or visor. It produces the objects,
recompiles the three controls and runs only the synthetic Rust values.
The output path must be new.

```sh
p=research/work-items/RE-001-i11362-clearinghouse-objects
export CARGO_NET_OFFLINE=true RUSTUP_NO_UPDATE_CHECK=1
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
python3 -B -u "$p/build.py" work/clearing
for f in objects.bin objects.json controls.json; do cmp "$p/$f" "work/clearing/$f"; done
```

For the remaining commands expose #115 read-only and noexec. The
model and graph checks only read the capture. See
[offline.log](offline.log) for the tested outputs and limits.

```sh
p=research/work-items/RE-001-i11362-clearinghouse-objects
python3 -B "$p/verify_graph.py"
python3 -B "$p/margin_replay.py"
python3 -B -m unittest discover -s tests -p test_clearinghouse_objects_115.py -v
```

All new sources use the repository MIT license. Existing input and
dependency licenses remain unchanged.
