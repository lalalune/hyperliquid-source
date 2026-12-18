# RE-006 #3915 · Which visitor diagnostic belongs to each book reader pair?

Component `orderbook`, Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `ea08a1903171829b6915179c1412e7798c29d2c8`. Static analysis.
Thirteen existing 25-byte windows have one unresolved PC32 field each.
This packet replaces their placements in place and preserves every prior
candidate. It adds no extent and requests no gate.

## Reproduce

Run from the repository root on Linux x86-64. Versions and raw results
are in [offline.log](offline.log). Only Rust host tests run.

```sh
p=research/work-items/RE-006-i3915-book-expected
mkdir -p work
rustfmt +1.95.0 --edition 2024 --check "$p/expected.rs"
python3 "$p/verify.py" >work/expected-replay.log
diff -u "$p/offline.log" work/expected-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier copies [expected.rs](expected.rs) into two fresh directories
and runs these commands in each. The code uses only std.

```sh
rustc +1.95.0 --edition 2024 expected.rs --test -o host
./host --test-threads=1
rustc +1.95.0 --edition 2024 expected.rs --crate-type rlib --emit=obj -Copt-level=3 -Coverflow-checks=yes
```

Initial recording used `python3 "$p/verify.py" --write >"$p/offline.log"`.
Registration used `python3 "$p/verify.py" --register` through
`tools/byte_windows_io.py`, then `make catalogue`.

## Evidence

All addresses are ELF VAs. [records.json](records.json) retains the two
parent FDEs, direct calls or jumps, error FDEs, decoded LEA sites, vtables,
method extents, destination scores and closest supporting references for
each case. The following pairs of distinct error FDEs load different
tables. Each pair resolves to the same method through RELATIVE entries
at table+24 following a null drop, zero size and alignment one.

| Reader error FDE pair | Method | Description | Placed literal |
|---|---|---|---|
| 0x588b200 / 0x58822b0 | 0x5941f50 | struct Book | 0x937ce9 |
| 0x58815b0 / 0x58852b0 | 0x59421f0 | struct Half | 0x937cf4 |
| 0x5881060 / 0x5884e70 | 0x5941ed0 | struct Slab | 0x937cca |
| 0x58df230 / 0x58df1a0 | 0x5941e30 | tuple struct BookOrders | 0x937e7d |
| 0x59194c0 / 0x5919440 | 0x5941d50 | enum UntriggeredOrder | 0x937de1 |
| 0x591e5a0 / 0x591e520 | 0x5942650 | enum Entry | 0x937cdf |
| 0x59efae0 / 0x59f05c0 | 0x5a2f070 | struct TwapTrigger | 0x93a4b1 |
| 0x5a239d0 / 0x5a23950 | 0x5a2ef90 | struct Trigger | 0x93a446 |
| 0x59f1540 / 0x59f1370 | 0x5a2f090 | struct WaitingTwap | 0x93a4c3 |
| 0x59f08d0 / 0x59f0090 | 0x5a2f170 | struct TwapSchedule | 0x93a4d5 |
| 0x59f20d0 / 0x59f2240 | 0x5a2f270 | struct TwapTracker | 0x93a49f |
| 0x59f1780 / 0x59f0f40 | 0x5a2f4b0 | struct TriggerOrder | 0x93a454 |
| 0x59f07d0 / 0x59f0320 | 0x5a2f010 | struct TrailingStopOrder | 0x93a4e8 |

## Inference and controls

The earlier [description witness](../RE-007-alt-visitor-description-witness/README.md)
uses a second diagnostic in the same function. A probe with the
[node runtime predictor](../RE-012-node115-node-runtime-expecting-placements/rebuild.py)
found no length-compatible element-count string for any of these methods.
Each description occurs more than once in the pool.

The input names and selected paths are hypotheses informed by existing
labels and [book reader types](../RE-001-node115-state-rmp-readers/harness/l/src/book.rs).
The Book reader nests BookOrders, which contains a Slab of Entry values.
The two Entry callers use 0x110-byte rows. TriggerOrder contains Trigger.
The emitter uses the MIT [census boundary](../../../src/node115-first-party-byte-census/src/expecting_wave3.rs).
No claim of blind type recovery follows from those inputs.

For each compiled literal, find every occurrence in .rodata, excluding
prefixes of longer descriptions in this set and positions immediately
after `tuple `. Score each by counting distinct other .rodata destinations
within 512 bytes loaded with seven-byte RIP-relative LEAs. Both the
instruction and its containing FDE start must be within 0x50000 bytes of
the method. All 25-byte FDEs are excluded. Require a unique positive
maximum. This locality rule is empirical. The verifier repeats prediction
with every 25-byte FDE in .text replaced in memory by traps, obtaining
the same paths and addresses. Removing one vtable method per pair fails.

The first pass omitted the tuple exclusion. For Book it selected
0x937e83 inside `tuple struct BookOrders`, scoring 54 against 46 for
0x937ce9. The former failed the full-body comparison and remains as
`rejected_initial`. The corrected rule therefore includes a refinement
made after looking at the mismatch. This is target-assisted placement.

## Implementation and comparison

Two identical compiler objects, 13 full STT_FUNC sections. Each loads the
writer and its method at +24, supplies a literal pointer and length and
tail-jumps indirectly. The verifier takes the string from the object
relocation's section. [raw.bin](raw.bin) holds 273/325 equal bytes.
[placed.bin](placed.bin) matches 325/325 in table order after applying
only R_X86_64_PC32 at +14 with addend -4. No masks remain. The CIE
matches and the target's 20-byte FDE matches after placing the CIE and
PC fields. The compiler emits four extra trailing zero bytes in the
last FDE (WaitingTwap), with the corresponding length difference.
No LSDA occurs here.

The host test checks all 13 messages and writer errors. There are 593
rejections of byte mutations and alternate destinations, plus the 13
missing-method controls. The indirect writer implementations, complete
vtable populations and caller equivalence remain open. Next compare the
error constructors that supply the two vtables per type.
