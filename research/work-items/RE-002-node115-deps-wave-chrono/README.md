# RE-002 #3929 · Resolving five Chrono formatters and ten callbacks

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `097ad78876c6e1aa516db032218f8c142595bb16` plus the
[dependency copies](../RE-002-node115-deps-wave-copies/) comparison.
Can separate code and data explain all 860 open fields in its five
14,641-byte DelayedFormat instances? Addresses are ELF VAs.

## Evidence

[Daily liner](../RE-001-node115-foundation-daily-liner/) supplies the
rustc 1.95.0 ThinLTO Chrono 0.4.38 compiler section, its 271 relocation
records and a distinct formatter at 0x150e1d0. Its reference bindings
supply shared symbols. Recompute the varying addresses before reading
any of the six formatter bodies. The original is a consistency control
only. Read no destinations from the dependency copies comparison.

* Find a unique aligned 67-entry signed switch table for each formatter
  using equal offsets into the corresponding FDE. Validate all 402 offsets.
  Associate the six arrays of abbreviated weekdays with the six functions
  in VA order. Verify the four adjacent arrays of 38 weekday and month
  slices and five Chrono Location records using RELATIVE pointers.
  Match the nearest preceding 733-byte table and the following six short
  formatting constants within 1 KiB of each weekday string pool.
* Match complete 1,791-byte OffsetFormat FDEs outside recorded compiler
  fields. Use [wave 18](../RE-002-node115-chrono-uint-wave18-census/)
  and [wave 2](../RE-002-node115-thinlto-wave2-census/) Chrono builds.
  The first has eight unmasked differences at 0x41c9110. The second matches
  that variant. Pair the six functions in VA order. All 14 direct calls
  in each agree on one RawVec reserve callee. That independent edge
  predicts 99 reserve calls per formatter.
* Find String writer tables with size 24, alignment 8 and four callback
  FDEs. Require a complete 270-byte write_char compiler match calling the
  same reserve helper. Rank by the distance from drop to write_fmt,
  rejecting ties. Choose the [Display](../RE-001-node115-foundation-liner/)
  callback closest to write_fmt and the Item drop closest to the formatter.
  Both callbacks must match complete compiler bodies using the independent
  Formatter::pad and sdallocx slots. Ordering and locality are hypotheses.
  The exact bytes test them.

| Formatter | OffsetFormat | Reserve | Writer table | Display | Item drop | Prior equal |
|---|---|---|---|---|---|---:|
| 0x17514e0 | 0x16e37c0 | 0x16e0cd0 | 0x640af78 | 0x16d9510 | 0x174ddc0 | 13,953 |
| 0x2e41fb0 | 0x2cd41d0 | 0x231e050 | 0x64512e0 | 0x2d49fc0 | 0x2df6b00 | 13,959 |
| 0x41cae90 | 0x41c9110 | 0x43bd910 | 0x648c4f0 | 0x44dbf70 | 0x41c6fa0 | 14,057 |
| 0x473c830 | 0x474c7c0 | 0x474e640 | 0x6495280 | 0x474c610 | 0x473c7e0 | 14,163 |
| 0x4ee55d0 | 0x581e350 | 0x5963a10 | 0x649f870 | 0x4f0df50 | 0x4e50970 | 14,059 |

Write S + A − P into original compiler zeroes. The five vendored-crates
windows rise from 70,191 to 73,205 equal bytes. The 23-byte Display and
35-byte Item drop copies add 290 new rust-core bytes. The 15 windows
match without masks. The earlier packet retains all partial comparisons
and the shorter 14,631-byte negative build. No first-party or gate credit.

`comparison.json` includes the six plans, writer alternatives, displacement
destinations, FDEs, compiler comparisons and unmasked results.
`placed.bin` contains the 15 placed compiler bodies. All 1,365 registered
fields fail the +8 control. Further controls change a switch entry, opcode,
vtable and distance tie. This is static reuse of pinned upstream builds.
Helper internals, other vtable methods, codegen provenance, actual types
and complete ELF equivalence remain open. Next isolate what caused the
shorter formatter in the minimal build.

## Offline replay

From repository root, Linux x86-64 and Python 3.12.3. See offline.log.
No captured execution. Use --write to regenerate the two comparison files.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-deps-wave-chrono
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py"
python3 -m unittest discover -s tests -p test_deps_wave_chrono_115.py -v
make catalogue-check
```
