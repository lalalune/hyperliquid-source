# RE-005 #3912 · VoteGlobalAction HH mode field

Component action-wire, dependency vendored-crates. Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base f8b2d5e869, checked on 8faabd0d99. Which HH modes does each
tagged serializer buffer and which call sites share the same code?

## Evidence

All addresses are ELF VAs. The dispatcher labels follow the adjacent
[VoteGlobal S study](../RE-005-i3912-vote-global-s/README.md). The
checker validates the four strings Action, VoteGlobal, type and
VoteGlobalAction and the direct call at each site. The payload
subtracts 20 from the initial word, selecting index 77 on borrow.
For 100 the signed table entry at index 80 leads to the following
observed sequence. The call with HH has length two and field count
four. On success a dword at payload +0x48 supplies the first field.

| Writer | Dispatcher call | Payload | Table | HH load | Constructor | Field call | Destination |
|---|---|---|---|---|---|---|---|
| Pretty JSON | 0x36b0549 | 0x46bd4e0 | 0x7d73ac | 0x46bd905 | 0x471d200 | 0x46bd964 | 0x46767c0 |
| Named MessagePack | 0x36b2ddf | 0x46c3d40 | 0x7d7904 | 0x46c42c9 | 0x471cf80 | 0x46c4352 | 0x4678210 |
| Owned MessagePack | 0x36b575f | 0x46bae40 | 0x7d71e4 | 0x46bb3c9 | 0x471d460 | 0x46bb452 | 0x4678210 |

FDEs 0x12b5924 and 0x12b5d4c cover [0x46767c0,0x467692c) and
[0x4678210,0x4678388). Count the second destination once. Both
compare the low byte (sil or dl) to 3. Equality sets tag 14 and
skips the allocation. For indices 0 through 2 the pointer table at
0x6494410 has three R_X86_64_RELATIVE entries pointing to e, x and d
at 0x7d0bd9, 0x7d0ea0 and 0x7d0ea1. The code builds tag 18 with
the index, Hip3BackstopLiquidatorMode at 0x7d2a0e (26 bytes) and the
one-byte name. It requests 64 bytes via 0x64df480, checks for null
and wraps the pointer with tag 15. Both paths store m (0x7da15e)
and length one, test vector length against capacity, grow on equality
and copy an 80-byte entry. JSON returns zero. MessagePack writes
0x8000000000000004 to the output slot. See census.json for raw
caller blocks, FDEs, relocation rows, linked destinations and controls.

## Implementation and comparison

This supports Option<Hip3BackstopLiquidatorMode> with None at 3 and
Some(E/X/D) at 0/1/2. The direct field probe uses the existing
vote_global.rs enum and serde ContentSerializer. It takes a vector
of pairs, isolating the observed argument from the rest of the
serializer. The MessagePack reference wrapper allows argument promotion.
The JSON root keeps the success return visible. The pair closure
initializes the value before assigning the field name. Dead-store
elimination removes the initial empty key. Direct tuple construction
produces equal lengths but writes the key first. It differs outside
relocations at 43 bytes starting at +137 and 45 starting at +140.
These source and profile choices are reconstruction hypotheses.

Two fresh builds reproduce the object bytes and comparison records.
Neither full object body is raw equal. JSON matches 322/364 raw,
320/320 outside RELA. MessagePack matches 334/376 and 332/332.
Each masks eleven four-byte PC32, GOTPCREL or PLT32 operands with
addend -4. The linked comparisons pass under those masks. The checker
resolves both mode tables and rejects a redirected pointer at each
index. It checks the None, null and capacity edges, flips a bit in
every byte, checks masked displacement changes and rejects shorter
and longer bodies. CIE and FDE programs agree excluding personality
displacement, CIE distance, start and LSDA displacement. Both 37-byte
LSDAs agree at 0x344ee4 and 0x3451c4 with their rebuilt counterparts.

Allocation error and cleanup panic helpers agree off their own
relocations. Extents differ for malloc (194/178), growth (100/88),
Content drop (1005/1079) and personality (1439/1424), node/build.
No vtable dispatch observed. Helper closure, exact placement, other
fields, invalid byte inputs, final encoded output and whole ELF
identity remain open. No gate change. Next trace the h call at
0x46c4374 and compare its option representation.

## Reproduce

Linux x86-64 repository root, binutils 2.42, Python 3.12.3,
pyelftools 0.33, Rust and Cargo 1.95.0. Use fresh paths and cached
locked crates. The build uses the RE-010 rmp0814 harness lock and a
scratch copy of serde 1.0.229 with private content exposed, outlining
attributes and extra vector users. Exact flags are in build.sh.
Static only. Neither executable runs.

```sh
d=research/work-items/RE-005-i3912-vote-global-hh
unset CARGO_TARGET_DIR
bash "$d/build.sh" work/l84/a
bash "$d/build.sh" work/l84/b
python3 -B "$d/census.py" --builds work/l84/a work/l84/b
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use --write on the paired check for recording. Initial registration
used `python3 -B "$d/register.py"` then `make catalogue`.
