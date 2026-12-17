# RE-001 · Placing sixteen node #115 Rust drop wrappers

Foundation / rust-core, #3906. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

At 063072f73 the [original packet](../paired-objects/) and its shard are
present, but research/byte-windows.json omits the shard and both evidence
pins. The original checker raises ValueError("registration"). Restore
that index entry once, using only the original unplaced compiler
sections. The original checker and all sixteen records are unchanged.

## Predicting destinations

The [fixed symbol assignments](symbols.tsv) are the start and symbol
columns of the original records. They were selected with target knowledge.
Recompile the original Rust probe twice. For each one-unit wrapper follow
the compiler PLT32 relocation into the same named two-unit tree symbol
as in the [instruction order comparison](../child-order/). Search all
complete .text FDEs outside the entire wrapper interval for exact matches
outside six compiler fields. Require all four allocator references and
the unwrap slot to agree with the unique dynamic slots for the two
previously established addends. Two to four copies survive per symbol.

Find external direct jumps to those copies by decoding the containing FDE.
In ten groups the closest caller FDEs before and after the excluded span
both point at the same copy within each group. For each wrapper, exclude
its own group and require every other two-sided group to agree on one Rust
Location address. Require a unique copy with that address and confirm any
available two-sided result for the excluded group.

The 0x2303d10 wrapper lacks a left witness. Among 0x2473980, 0x3937960
and 0x5243a40 only 0x2473980 references the shared 0x642fba8 Location.
This is a cohort-specific inference. The targets were already known from
earlier work. No claim of blind prediction, original types, joint build
or independent whole-node layout.

Compute both displacements with S + A - P before reading any held-out
wrapper for comparison. Substituting each alternate matching tree passes
the old masks but fails raw equality. Mutating either field also fails.
[All 652 predicted bytes](offline.log) agree, including 112 bytes that
differ in the original compiler output. Per the [credit review](../../../RE-001-node115-placed-credit-revert/README.md)
the node-derived predictions are diagnostics only. The index recovers
652 compared bytes, 540 raw equal, 524 equal outside 32 four-byte fields
and zero raw-equal wrappers. No child credit changes.

## Replay

Run in the checkout root with Python 3, Capstone 5.0.7 and rustc 1.95.0
with x86_64-unknown-linux-gnu std. No captured binary execution.

```sh
make fde-index
d=research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings
python3 "$d/paired-placement/replay.py" >work/placement.log
cmp work/placement.log "$d/paired-placement/offline.log"
python3 "$d/paired-objects/check.py" >work/pairs.log
cmp work/pairs.log "$d/paired-objects/offline.log"
python3 "$d/child-order/verify.py" >work/children.log
cmp work/children.log "$d/child-order/offline.log"
(cd "$d/paired-placement" && shasum -a 256 -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make catalogue-check
```

The optional replay.py --emit writes only placed.bin. The index points
to the earlier compiler archive and relocation records exclusively.
