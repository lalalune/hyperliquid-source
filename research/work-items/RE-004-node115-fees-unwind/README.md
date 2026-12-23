# RE-004 #3913 / #11364 · Unwind records of compared fees windows (partial)

Fees, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only: the node is parsed,
the harness crates are compiled, never linked or run. No new code windows; this adds the unwind dimension.

## Question

The identity gate of #3913 needs unwind data compared. The bulk comparison
[RE-002-node115-unwind-comparison](../RE-002-node115-unwind-comparison/README.md) (Dec 17) has a result for 264 of the
408 compared fees windows (set A of the [fees function inventory](../RE-004-node115-fees-function-inventory/README.md)).
Do the other 144 reproduce their `.eh_frame` FDE, CIE, personality and `.gcc_except_table` entry?

## Method

[unwind.py](unwind.py) takes the 144 windows, follows each registry entry's evidence and source paths to its packet,
and collects the top-level Cargo harnesses of those packets (27). It builds each one with the bulk tool's own
`compare.py` release build and ledger (`work/fees-unwind`), so binding and comparison follow the same rule: a
compiled function binds to a window when its complete code equals the node outside relocation fields, and the record
is compared by `tools/unwind_compare_115.py`. Only the fees rows are reported.

## Result

| Fees windows (set A, 408) | Windows | FDE function bytes |
| --- | ---: | ---: |
| Bulk comparison, unwind record equal | 264 | 254,645 |
| This packet, unwind record equal | 116 | 122,451 |
| This packet, equal except end-of-object padding | 4 | 4,375 |
| Not bound to a compiled function | 24 | 22,147 |

So 384 of 408 compared fees windows (380 equal, 4 padding-only) now have a compared unwind record. No bound window
differs in the call-frame program, CIE, personality, LSDA or call-site ranges.
Per window: [results.tsv](results.tsv); totals: [summary.json](summary.json); all commands and output:
[offline.log](offline.log).

Seven windows that the default build of `compare.py` did not bind (`0x180e2c0`, `0x2745e10`, `0x3393070`, `0x3674670`,
`0x3ff6740`, `0x4027ad0`, `0x47e5be0`) are equal from their packets' own builds (unit counts, features, one LLVM flag
of the rolling-pair packet), fed in with `unwind.py --objects`; the commands are in the second part of offline.log.

Third part (Dec 23): 31 packets build their functions with rustc directly or from a nested harness, so
`--build` found no Cargo harness for them. [collect.sh](collect.sh) runs the own build script of each packet with
[collect_rustc/rustc](collect_rustc/rustc) first on PATH. That stand-in runs the real rustc unchanged and copies the
objects it wrote; with `SAVE_TEMPS=1` (only for the three fees-data-objects builds, which link an executable) it adds
`-C save-temps` to keep the post-LTO objects. The objects go to the ledger through `unwind.py --objects`, so the
binding rule is unchanged: complete code equal outside relocation fields. This bound 55 more windows (54 equal, 1
padding-only) and turned two padding-only results into equal ones (`0x3028a30`, `0x3f3b5c0`, now also bound from
tracker-drop). The third part of offline.log has every command and its output.

The 24 open windows:

- 6 are extent mismatches in the catalogue (`0x3c15ba0`, `0x3c16680`, `0x3c193d0`, `0x3c1ae50`, `0x5497eb0`,
  `0x5499f70`); no compiled body has their size.
- `0x46a6860` (owned fill fee scaling) has only a near-miss build, whose landing-pad tail differs.
- 17 have no compiled source in the repository (placed.bin, placed-operand copies or archived objects):
  `0x24a5b60` `0x27586c0` `0x2898e50` `0x28b7cf0` `0x294bcd0` `0x2a8aa70` `0x3674da0` `0x36752b0` `0x3c17fc0`
  `0x3c18260` `0x3c1a250` `0x3c1a3f0` `0x4506370` `0x4d766d0` `0x4d77590` `0x5ab7f60` `0x5ab80d0`.
  The archived-object builds (RE-001-i3913-fees-expecting-and-business-refs rebuild.py, wave1 debug census
  verify.py) wrote no object in this checkout.

## Limits

Inference: a padding-only result means the FDE sits last in its object, as in the bulk packet. Unknown: whether the
17 windows without a compiled source would bind once one exists. The ledger also binds windows of other components; they are not reported here.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 and the locked crates in the cargo cache:

```sh
p=research/work-items/RE-004-node115-fees-unwind
python3 -B $p/unwind.py --plan
python3 -B $p/unwind.py --build     (about 12 minutes at CARGO_BUILD_JOBS=3)
python3 -B $p/unwind.py --objects NAME DIR   (packet builds, see offline.log)
bash $p/collect.sh                          (third part, about 45 minutes)
python3 -B $p/unwind.py --report
python3 -B $p/unwind.py --check     (no compiler)
(cd $p && sha256sum -c MANIFEST.sha256)
```

New code is MIT.
