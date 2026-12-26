# RE-009 #3923 · ABCI unwind records for node #115

[ledger.tsv](ledger.tsv) covers all 2,392 first-party ABCI windows registered
at `d6bea739e5834ea27088a9267d4865b8028aaae4`. The Linux x86-64 target
has SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
It is read as data only. No captured or rebuilt program is run.

| Result | Functions | FDE bytes | Exception table bytes |
| --- | ---: | ---: | ---: |
| Equal | 2,226 | 107,160 | 25,735 |
| Padding difference | 23 | 1,956 | 852 |
| Open | 143 | 11,236 | 6,210 |

The remaining 166 rows are selected by `--remaining`. For example,
`0x4000c30` and `0x40fd150` each have a 397-byte exception table with
no full comparison here. A matching exception table alone does not
establish a matching call frame program.

## Scope and evidence

The denominator is the registry's node115 windows with component abci
and no dependency tag. It includes the size mismatch at `0x452aab0`.
Functions with no registration are outside this table. Registrations
and owner moves since the issue's earlier snapshot change the denominator.
Every selected extent must match a target FDE and the registered body digest.

1. The original bulk survey alone has 761 equal rows in this set. The
   repository's `tools/unwind_registry.py` imports that survey and later
   ledgers, checks their record digests against the target and gives
   2,191 equal, 16 padding and 185 missing results. Its evidence paths
   below research/work-items identify the winning sources.
2. [supplement.tsv](supplement.tsv) indexes 43 compiler records for 40
   of the unresolved starts in 31 packets. Each pointer gives the packet,
   zero-based record index (a dash for the top-level spot-user writer)
   and compiler-side field. The checker verifies the target SHA-256 and
   function digest and compares range, CFA program, CIE, personality,
   LSDA and type references. It uses the four-byte padding rule of
   `tools/unwind_compare_115.py`. This adds 29 exact results for missing
   starts and resolves two earlier padding differences. For `0x1f3d760`
   the earlier JSON restore build differs in range and LSDA, while the
   state JSON visitor matches. Both observations remain in the supplement.
3. [rebuild.py](rebuild.py) reuses five locked Rust builds, selects the
   object function by extent and original unlinked body SHA-256 and checks
   its code against the target outside the object relocation fields.
   [frames.json](frames.json) records the parsed compiler fields.
   State setup `0x548ce30`, vote collector `0x50ee500`, vote step
   `0x54cae80` and recording step `0x54ca6b0` match. Weighted median
   `0x41f9720` differs in padding.

Each start counts once. An exact comparison takes precedence over a
padding difference or other mismatch. Open means no complete record was
found in these sources. FDE and LSDA sizes follow the shared checker.
They do not include shared CIE or search-table bytes and are not a claim
of unique file coverage. No registry, byte total or gate changes.

## Reproduce

From the repository root on Linux x86-64 with Rust 1.95.0, Cargo and the
repository's Python dependencies installed, run

```sh
p=research/work-items/RE-009-i3923-abci-unwind-ledger
python3 -B "$p/rebuild.py"
python3 -B "$p/ledger.py"
python3 -B "$p/ledger.py" --remaining
python3 -B tools/run_tests.py tests --only tests/test_abci_unwind_ledger_115.py
```

The first command compares the rebuilt objects with frames.json. The
second compares the live registry and evidence with the committed table.
The tests keep the snapshot membership fixed across later owner moves.
For an intentional refresh, use `rebuild.py --write`, then
`ledger.py --write`, update summary.json from stdout, review any new
evidence and regenerate the manifest.
