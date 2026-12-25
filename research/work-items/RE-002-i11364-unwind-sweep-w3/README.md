# RE-002 #11364 · Unwind records of registered windows without a result, third sweep

- **Component ID**: unwind records across components (delivery area 4 of #3929, issue #11364)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: rustc 1.95.0 (59807616e 2026-04-14), LLVM 22.1.2, x86-64 Ubuntu 24.04, crates from the local cargo cache only
- **Claim status**: observation (record comparison of rebuilt objects against #115); inference where marked
- **Scope**: windows that the catalogue lists as compared over one complete FDE and that no ledger read by
  `tools/unwind_registry.py` had a result for, plus windows whose earlier verdict improves. No code window is registered
  and no gate changes.
- **Static only**: the node is parsed, never executed.

## Question

Do the unwind records of these windows match #115 too, once their code is rebuilt by the packets it comes from?

## Result

| Group | Windows | FDE bytes | Exception table bytes |
| --- | ---: | ---: | ---: |
| `open.equal` (new result, full record equal) | 2,067 | 158,016 | 91,945 |
| `improved.equal` (earlier `padding` or `call-site-ranges`, now equal) | 22 | 1,812 | 1,135 |
| `open.padding` (new result, equal except end-of-object padding) | 52 | 3,836 | 2,157 |
| `open.call-site-ranges` (new result, call-site rows differ) | 2 | 136 | 64 |
| **Rows in `results.tsv`** | 2,143 | 163,800 | 95,301 |

325 builds were tried and 252 of them gave objects:

| Kind of build | Tried | Gave objects | Windows here |
| --- | ---: | ---: | ---: |
| harness crate, its own settings | 208 | 162 | 389 |
| harness crate, rematch profile and unit count | 24 | 24 | 62 |
| commands of the packet's README | 93 | 66 | 1,692 |

- **Same finding as in the earlier sweeps.** Where the code matches, the record matches, apart from end-of-object padding
  and a few exception tables.
- `padding` differs only in the four extra `DW_CFA_nop` bytes that the last FDE of an input object gets.
- The two `call-site-ranges` windows, `0x23a5800` and `0x516a430`, have the same code and the same table difference. #115 has
  a row `309+21 -> 375` around the call at +0x145 (to `0x26cbc00` and `0x53e9410`), so an unwinding callee reaches the
  cleanup at +0x177. The build has no landing pad for that call: its first row is `0+335` with none. The other
  three rows are equal. Inference: in the build LLVM could see that the callee does not unwind, as in the windows of
  [RE-002-i11364-callsite-windows](../RE-002-i11364-callsite-windows/README.md). Two probes did not settle
  them: the packet's build gives the same difference at 8, 16, 32 and 64 codegen units, and no equal code at 1, 2 or 4 units or
  without LTO.

- **Not listed here:** 2188 rebuilt windows that a component packet had already found equal, in a file the importer does not
  read. `COMPONENT` in [verify.py](verify.py) names those files and [summary.json](summary.json) has the count for each.

## Method

1. `sweep.py crates` builds a harness crate once, as `compare.py` of
   [RE-002-node115-unwind-comparison](../RE-002-node115-unwind-comparison/README.md) does. `DIR@UNITS` repeats a build of the
   `RE-002-node115-harness-rematch-*` packets with their profile and codegen-unit count.
2. `sweep.py commands` runs the build commands that a packet's own README gives. Most packets with single source files need
   this: they pass their own `--extern` crates, features and unit counts, and `compare.py --rustc` could not compile them.
   The commands run in a throwaway overlay of the checkout, without network and with the node's execute bit removed.
   `/tmp` is private there and every other path is read-only. The builds in [harnesses.tsv](harnesses.tsv) ran before that
   last restriction was added, except the last few; it changes where a command can write, not what it compiles.
   [rustc_shim.py](rustc_shim.py) runs the real compiler with `-C save-temps` and keeps each object.
3. A window is bound to a compiled function when the complete code is equal outside that function's relocation fields.
   `verify.py --report` merges the ledgers.

[harnesses.tsv](harnesses.tsv) lists every build, its error if it had one, and the windows it gave here. An `exit N` note on a
README build is the packet's own later step; the objects it had written by then are read. `exit 124` is the 420 s limit.

## Files

| File | Content |
| --- | --- |
| [results.tsv](results.tsv) | one row per window: owning packet, earlier verdict, verdict, record digest, build, symbol |
| [records.jsonl](records.jsonl) | compiled call-frame program and exception table of every window that is not equal |
| [summary.json](summary.json) | totals, and the packets that own the windows still without a result |

`verify.py` recomputes every verdict from #115. For unequal windows it derives the verdict again from the kept bytes. Seven
negative controls are rejected ([offline.log](offline.log)).

## Limits and unknowns

- The binding is the code, not its call targets. 6 equal windows have fewer than 8 code bytes
  outside relocation fields (`literal` in [results.tsv](results.tsv)).
- 7,698 compared windows still have no result in any of these ledgers. The largest groups are placement packets, whose bodies come from other
  packets' builds that this sweep did not reach or that did not bind.
- Some harnesses could not be built, because their locked crates are not in the local cache. Nothing was downloaded.

## Reproduce

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-w3
python3 -B $p/verify.py
python3 -B -m unittest tests.test_unwind_sweep_w3_11364
(cd $p && sha256sum -c MANIFEST.sha256)
# rebuild one entry of each kind
echo research/work-items/RE-010-node115-signature-votes-identity/probe@16 > work/crates.txt
echo RE-009-i3923-abci-root-maps-wave2-115 > work/packets.txt
python3 -B $p/sweep.py crates work/crates.txt work/unwind-sweep-w3/crates
python3 -B $p/sweep.py commands work/packets.txt work/unwind-sweep-w3/commands
```
