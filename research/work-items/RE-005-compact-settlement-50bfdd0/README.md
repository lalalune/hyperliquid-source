# RE-005 #3912 · Compact OutcomeSettlement at 0x50bfdd0

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d683f70021. Static analysis only. Addresses are ELF VAs.

## Observations

The .text FDE [0x50bfdd0, 0x50c01d0) is called at 0x5006ee7,
0x5006f32 and 0x50c60c0. The last site belongs to the
[OutcomeDeployOperation writer](../RE-010-node115-action-wire-owned-inventory/).
0x50bfe75 loads a qword at record offset 144 for the integer writer.
The result is copied into the output vector after checking capacity and
zero length. The next field receives the record base. The details slice
comes from offsets 32 and 40, the name/description pair from offset 48
and the side names from offset 96. Nonzero field returns skip the
closing brace. The alternate compound at 0x50c002b passes error code
10 and zero line and column through a GOT slot.

## Reconstruction

The [pretty sibling](../RE-005-outcome-settlement-50bf960/) and the
four keys support the OutcomeSettlement interpretation. [probe.rs](probe.rs)
uses Index, Text, a pair and a tuple wrapper. Nominal types and the
original build partition remain inferred. [vec.rs](vec.rs) specializes
compact punctuation, quoting, integer output and the details field.
Both vector writes reserve space before initializing spare bytes and
updating length. The integer digits borrow a separate itoa buffer.
The brace callback remains out of line. Using a single success return
in close_fields recovered the zeroing instruction at 0x50bffff.
Omitting the explicit serializer reborrow swaps the load and compare
at 0x50bfee5. This equal-length control fails at ten fixed bytes.

## Comparison and limits

Two clean locked builds agree on code, relocations, local direct callees
and frame records. The STT_FUNC and FDE span 1,024 bytes. 934 bytes
match raw, all 920 outside the 26 four-byte fields agree. One
relocation-qualified writer, zero raw-equal writers. [bodies.bin](bodies.bin)
contains the unplaced object. [census.json](census.json) preserves the
five PC32, nineteen PLT32 and two GOTPCREL fields. CIE and CFI agree
apart from placement. No LSDA or vtable operands.

[census.py](census.py) resolves the addresses with the writer replaced
by either 00 or ff. The sibling at 0x50c05fa and surrounding code
supply the four field keys. 0x50c6304 and 0x50c6310 supply the closing
brace and append target. Separate call sites identify each remaining
callee, including the two named_field instantiations distinguished by
key. Dynamic relocation 0x64df508 binds memcpy and 0x64e0b08 points to
0x5c54800. Every displacement predicts its linked bytes. Placement is
diagnostic. Wrong destinations, missing first mask, endpoint corruption
and both adjacent lengths fail. [offline.log](offline.log) includes the
same-length control.

Escape, integer formatting and append qualify outside relocations in
this build. Text field (509 vs 532), pair (724 vs 881), side names
(626 vs 864) and reserve (127 vs 142) differ. The syntax error helper
has only a slot and target extent check. Dynamic memcpy implementation,
joint helper closure, data placement and whole-ELF identity remain open.
No helper or twin credit and no gate change. Next compare the compact
pair and side-name writers at 0x51156a0 and 0x5114e20.

## Replay

Repository root, Linux x86-64, rustc and Cargo 1.95.0, Python 3.12,
GNU binutils 2.42. [build.sh](build.sh) uses the RE-010 harness lock,
private copies of serde_core and serde_json with inline hints, ThinLTO,
overflow checks, 13 dependency and three binary codegen units. No probe
or captured executable is run.

```sh
d=research/work-items/RE-005-compact-settlement-50bfdd0
bash "$d/build.sh" work/st15a
bash "$d/build.sh" work/st15b
bash "$d/build.sh" work/st15control control
python3 -B "$d/census.py" --builds work/st15a work/st15b > work/settlement.log
python3 -B "$d/control.py" work/st15control >> work/settlement.log
diff -u "$d/offline.log" work/settlement.log
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

For registration add `--write --register` to the two-build census and run
`make catalogue`. Registration emits one additional status line.
