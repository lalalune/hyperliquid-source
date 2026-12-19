# RE-009 #115: HashSignatureTracker visit_seq copies in the codegen unit with an outlined HashHardQuorum drop

Issue #3923, lane abci-lead. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured node was only read, never executed.

## Result

**2 new windows, 4,300 bytes (`0x483ea30`, `0x483f2a0`, 2,150 bytes each). Both are equal to the compiled body outside
relocation fields (3,988 bytes outside relocation fields in the two windows together; 4,003 bytes raw-equal). Neither window
is raw-equal.**

Both functions are the derived `HashSignatureTracker` `Visitor::visit_seq` over a byte string with the rmp-serde error type,
the same source as `0x186a120`/`0x186a990` in
[RE-001-node115-foundation-map-drop-visit-seq](../RE-001-node115-foundation-map-drop-visit-seq/). Each names its struct with
its own text (`struct HashSignatureTracker with N elements`). `<AbciDigest>` and `<L1Hash>` compile to the same code, so the
type parameter is not told apart. Owner `abci`, as for the earlier pair.

## What differs from 0x186a120

Observed in #115 (disassembly): the two shapes differ in register choice and in one drop call. In the loop
that drops the `qrs: Vec<(u64, HashHardQuorum<H>)>` rows (stride 0x68):

* `0x186a120` calls `0x22fc4b0` (248 B) with the row address: the tuple drop, with the `HashHardQuorum` drop inlined into it.
* `0x483ea30` calls `0x5b0d830` (362 B) with the row address plus 8: the tuple drop is inlined into the loop and
  `drop_in_place::<HashHardQuorum<H>>` stays out of line.

Inference: in #115 the codegen unit of `0x483ea30` holds another user of `drop_in_place::<HashHardQuorum<H>>`, so LLVM
keeps it out of line there. `0x5b0d830` has 81 direct call sites in #115 and `0x22fc4b0` has 96 (rel32 scan, not in the log).

## Harness change

The harness is the foundation packet harness with one added line in `exercise_all`:
`use_it::<Vec<HashHardQuorum<L1Hash>>>(b); use_it::<Vec<HashHardQuorum<AbciDigest>>>(b);`. The `Vec` reader drops rows of
`HashHardQuorum<H>` on its error path, in the same codegen unit as the tracker reader. That is a build device that gives the
drop a second user, not a claim about which node code does so. A first trial with a separate generic function dropping an
`Option<HashHardQuorum<H>>` landed in another codegen unit and did not change the body (negative result, not logged).

Negative control in [offline.log](offline.log): the unchanged foundation harness gives 1,970 / 1,969 equal bytes and no match
for these two windows. The changed harness matches both, in two builds in different directories.

## Limits

* Callee bodies are not compared here (`records.json`, `"equal": false` for the drops and `dying_next`), as in the
  foundation packet. Only the calls are checked.
* The larger family members (`0x1ef3000`/`0x1f8c2f0` 9,838 B, `0x4000c30`/`0x40fd150` 9,410 B, `0x2ff1ad0`/`0x2ff22a0`
  1,990 B, `0x404c260` 2,242 B) are other shapes and stay open.

## Reproduce

```
bash build.sh WORK/a 16
bash build.sh WORK/b 16
python3 -B replay.py --write WORK/a WORK/b
python3 -B replay.py
python3 -B control.py WORK/a
python3 -B register.py
python3 -B -m unittest tests/test_abci_hst_visit_seq_variant_115.py
```
