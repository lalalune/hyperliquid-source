# RE-007 #3920 · `.eh_frame` data windows of dex-registry functions from rebuilt unwind records

- **Target**: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component**: dex-registry (acceptance issue #3920; unwind tracking #11364)
- **Registered**: 75 data windows over `.eh_frame` in
  [dex-registry-unwind-eh-frame.json](../../data-windows/dex-registry-unwind-eh-frame.json): 84 FDEs, 6,088 bytes,
  of which 5,284 are compiled bytes and 804 are filled link-field bytes (67 first-party FDEs, 17 of
  dependency-tagged dex-registry windows). 33 exception tables (3,670 B) are extracted and checked, not
  registered (as in RE-002).
- **Static only**: the node is parsed. The harness crates are compiled, never linked or run.

## Observations

Before this packet, 334 of the 576 first-party dex-registry `.text` windows and 66 of the 143 dependency-tagged ones
had their FDE inside an `.eh_frame` data window ([offline.log](offline.log), `coverage.py`). The RE-002 unwind comparison
lists most of the other packets as `not-built` or `other-build`, so its extraction does not reach them.

`extract.py` runs thirteen dex-registry harness builds again with the flags their packets give:

| Build | RUSTFLAGS | Objects | Records kept |
|---|---|---:|---:|
| RE-007-node115-dex-registry-identity-batch-9 | `-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=70` | 121 | 17 |
| RE-007-node115-dex-registry-identity-batch-10 | same | 168 | 25 |
| RE-007-node115-dex-registry-identity-batch-12 | `-C save-temps -C symbol-mangling-version=v0` | 168 | 8 |
| RE-002-node115-serde-family-b, features rmp+content | `-C save-temps -C symbol-mangling-version=v0`, codegen-units 16 | 134 | 16 |
| RE-002-node115-serde-family-b, features json+content | same | 134 | 8 |
| RE-002-node115-serde-family-b, features second+content | same | 134 | 8 |
| RE-007-node115-dex-registry-identity-batch-4 | the PLAN (cfg, codegen units) pairs of its verify.py, `-C save-temps` | 50 | 19 |
| RE-007-node115-dex-registry-identity-batch-7 | same helpers, PLAN of batch 7 | 39 | 5 |
| RE-007-node115-dex-registry-identity-batch-8 | same helpers, PLAN of batch 8 | 45 | 14 |
| RE-004-i3908-p02g-order-core-pretty | `-C save-temps`, `--target x86_64-unknown-linux-gnu` (its `census.py --rebuild`) | 153 | 20 |
| RE-007-node115-container-drops | its `build.sh` (five probe crates, six codegen-unit contexts), objects of `OUT/objects` | 32 | 9 |
| RE-012-node115-state-encoders | every configuration of its packet.json, built by its `engine.py` `build()` | 178 | 6 |

The serde-family-b builds are those of its `build.sh` and `builds.txt` without the linker override (`true`), a
cross-build device that also stops the build scripts on a Linux host. The objects are taken before linking; the
final link of its binary fails on missing allocator symbols, which `extract.py` accepts when the objects exist.

A compiled function counts for a window when its record has the same compared fields as the node record (frame
digest), its size is the window size, and its code is equal outside relocation fields (the matcher of
RE-002-node115-unwind-data-windows/extract.py, unchanged). The builds overlap, so the 155 kept records name
100 distinct starts; the first build in file order wins for a start. `register.py` leaves out 16 of them because another
packet already registered their bytes (RE-002-i11364-elf-layout-data-w3-unwind-rebuilds, 718950e695, registered 15
of them, 7 of which this packet had registered first; those 7 windows are withdrawn here so no extent is counted
twice), which leaves 84 FDEs. On main e7fa47f7ab, the third batch moves first-party coverage from 401 to 413 of
586 windows and dependency coverage from 95 to 98 of 147. (A first run on 25d77be264, before the w3 packet, kept
99 FDEs: offline.log.)
On main at the second batch, first-party coverage went from 359 to 389 of 577 windows
and dependency coverage from 66 to 80 of 146 (the first batch had moved first-party coverage from 334 to 359 of 576).

## Method

`register.py` runs RE-002-node115-unwind-data-windows/register.py unchanged, with this packet as its home (records
from `extract/`, shard `dex-registry-unwind-eh-frame.json`, ids `node115-unwind-dexreg-fde-<address>`). It fills
the CIE pointer (P-C), pc_begin (S-P) and LSDA pointer (L-P) from node addresses: C is the node CIE with the
compiled CIE content and personality, S the start of the registered `.text` window, L read from the node FDE.
Everything else is compiled bytes.

**Filled bytes are not compiled content.** The windows have `relocations: null`, so the catalogue counts the 688
filled bytes as equal non-relocation bytes. They were computed from #115 addresses.

## Reproduce

```sh
p=research/work-items/RE-007-i3920-dex-registry-unwind-data-windows
python3 -B $p/extract.py --build-root $TMPDIR/unw   # about an hour with 3 cargo jobs; needs rustc 1.95.0
(cd $p && python3 -B register.py && python3 -B register.py --check)
python3 $p/coverage.py dex-registry                  # run from the repository root
python3 tools/run_tests.py --only tests/test_dex_registry_unwind_data_windows_115.py
```

`--check` and the test need only the committed files and the node.

## Unknowns and next

- 188 first-party and 66 dependency dex-registry windows still have no `.eh_frame` window. Groups by evidence
  packet include exact-copy registrations, RE-001-i3920-dex-registry-relocations-wave2, container drops,
  RE-004-i3908-p02g-order-core-pretty and RE-012-node115-state-encoders. Adding their builds to `extract.py` is
  the next step.
- Exception tables are kept in `lsda.bin` and not registered, as in RE-002.
