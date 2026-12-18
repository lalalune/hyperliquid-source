# RE-001 #3906 · Which JSON map visitors read the vote tracker and its peers?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 98d620e7ae plus the [vote-pair specialization](../RE-001-foundation-vote-pair/).
Static ELF and object comparison only. All six rows are map-reader entries
in [functions.tsv](../RE-001-node115-foundation-owner-evidence/functions.tsv).

## Observations

ELF .text VAs, exclusive ends, file offset VA minus 0x1000. Each incoming
E8 is inside the caller FDE recorded in [census.json](census.json). The
callee reads the 13 bytes at 0x5f7454 ("duplicate key") and calls 0x2e322d0.

| Complete FDE | E8 site | Raw equal | Outside fields | Fields | LSDA bytes |
|---|---|---|---|---|---|
| 0x2788380..0x278863a | 0x2d5d5f9 | 664/698 | 662/662 | 9 | 20 |
| 0x278b290..0x278b45e | 0x2d8e019 | 428/462 | 426/426 | 9 | 16 |
| 0x278bce0..0x278bf46 | 0x2d7a7f9 | 560/614 | 558/558 | 14 | 40 |
| 0x2799d90..0x2799ffd | 0x2d83765 | 551/621 | 549/549 | 18 | 72 |
| 0x27b1750..0x27b1acb | 0x2d74779 | 838/891 | 835/835 | 14 | 40 |
| 0x27bdc40..0x27bde3f | 0x2d72b85 | 477/511 | 475/475 | 9 | 16 |

At 0x2799df0 the row stride is 0x110. The key check calls 0x1db9bd0.
The call at 0x2799e34 reaches 0x1dbd1f0, whose E8 at 0x1dbd281
reaches the [state reader](../RE-001-foundation-key-json/) at 0x1f38bd0.
The comparison at 0x2799e43 tests 0x87. The two element cleanups
0x2305ec0 and 0x277c620 have different destinations despite identical
unlinked bodies. Their relocations name separate compiled symbols in
units 09 and 03. Both call 0x247fd40. The 194-byte vector drop at
0x277d9c0 reaches 0x2305ec0 twice. All five immediate helpers (two
readers, two element drops, vector drop) match outside relocation fields
when selected by symbol. The constructor 0x2d9a9f0 misses at 353 vs 356.
No helper is registered here.

## Inference and controls

[stage.py](stage.py) keeps the generic L1Map Rows::visit_map out of line
in the vote-pair library. The control without the attribute emits none of the four
default-profile map arms in unit 03. This is a code generation experiment.
The original inline attributes are unknown.

* 0x2788380 fits EthEventId and FinishedDeposit. Both accessors at
  0x1db9590 and 0x1dbc050 match independently outside fields.
* 0x278b290 and 0x27bdc40 fit Date (NonZeroI32) with AddCrossScaledVlm
  and Aqav2DayHistory respectively. At default settings the map bodies
  are 468 and 532 bytes. With LLVM inline threshold 90 both call the
  same 107-byte key accessor 0x1db9c90. Their value accessors 0x1dba150
  and 0x1dbe340 match too, including the calls at 0x1dba1e1 and
  0x1dbe3cd to 0x1f89700 and 0x1f018a0. These are measured destinations,
  without transitive reader identity. At 0x27b5930 the same 462-byte
  layout calls 0x1dbd750 instead, which reaches 0x1eecc90. It receives
  no credit. Both constructors at 0x2dac950 and 0x2dab170 are 411 vs
  414 bytes. The two growth helpers match outside their fields.
* 0x278bce0 fits Perp and Perp. Perp and Spot emit the same body.
  0x278f8f0 has the same layout but uses 0x64e65d0 and 0x2da9570
  in place of 0x64e6548 and 0x2da3b70. Both growth slots resolve to
  0x43bbbf0. Only one representative is counted. The key helper at
  0x1dbe640 has 175 vs 184 bytes.
* 0x2799d90 fits a unit key and UniqueKeyState over VoteGlobalAction.
  The result above supports this layout beyond the visitor itself.
* 0x27b1750 fits User and Option of StarUserState. The key helper
  0x285f6c0 matches. The 384-byte helper 0x22aa770 differs and the
  constructor has 466 vs 462 bytes. The value type remains provisional.

All type names denote layout representatives. The comparison also covers
0x278d3e0, 0x27c0710 and 0x27c5680 as controls only. Their unlinked
hashes already occur at 0x3749060, 0x3735bf0 and 0x3755170 respectively.
The log records all equal-length masked candidates, including upper copies.
Only one FDE per selected body also has all the measured destinations.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12.3, pyelftools 0.33.
Run at the repository root using fresh relative output paths and cached
locked inputs. Neither the captured node nor the built programs are run.

```sh
d=research/work-items/RE-001-foundation-map-json
python3 -B "$d/stage.py" work/rows15
python3 -B research/work-items/RE-001-foundation-vote-pair/action.py --stage work/both14
for out in work/rows15a work/rows15b work/both14a; do
  src=work/rows15
  if test "$out" = work/both14a; then src=work/both14; fi
  CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
    cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$src/Cargo.toml" --target-dir "$out"
done
for out in work/date15clean work/date15b; do
  CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
    cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path work/rows15/b/Cargo.toml --target-dir "$out" -- -Cllvm-args=-inline-threshold=90
done
python3 -B "$d/census.py" work/rows15a work/rows15b work/both14a work/date15clean work/date15b >work/replay15.log
cmp "$d/offline.log" work/replay15.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2799d90 --stop-address=0x2799ffd artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x1dbd1f0 --stop-address=0x1dbd2a7 artifacts/node/115/hl-node
```

Append --write to the census command to regenerate the JSON and body pack.
Register with `python3 -B "$d/register.py"` and `make catalogue`.

## Results and limits

All 16 inspected library objects agree across the two builds of each
profile. The first threshold-90 set was isolated from a compiler sweep
by object prefix and compared to a fresh standalone build. Six distinct
full FDEs, zero raw-equal, 3,518/3,797 bytes raw and 3,505/3,505 outside 73
four-byte PC32, PLT32 and GOTPCREL fields with addend -4. CFI instructions
and LSDA bytes agree. [offline.log](offline.log) preserves raw differences,
symbol bindings, GOT resolutions, child sizes and negative results.
All 30,376 single-bit mutations, redirected first fields, one-byte shifts
and length changes by one fail the combined checks.

Destinations come from #115. Final link placement, CIE/personality,
transitive helpers, paths and the read.rs line 597 vs 570 difference
remain open. No vtable identity, runtime behavior or gate claim.
Next compare the sort and ring branches inside 0x2d9a9f0 to explain
the three-byte discrepancy.
