# RE-007 #3920 · `.eh_frame` data windows of dex-registry functions from rebuilt unwind records

- **Target**: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component**: dex-registry (acceptance issue #3920; unwind tracking #11364)
- **Registered**: 24 data windows over `.eh_frame` in
  [dex-registry-unwind-eh-frame.json](../../data-windows/dex-registry-unwind-eh-frame.json): 25 FDEs, 1,612 bytes,
  of which 1,340 are compiled bytes and 272 are filled link-field bytes. 18 exception tables (2,902 B) are
  extracted and checked, not registered (as in RE-002).
- **Static only**: the node is parsed. The harness crates are compiled, never linked or run.

## Observations

Before this packet, 334 of the 576 first-party dex-registry `.text` windows and 66 of the 143 dependency-tagged ones
had their FDE inside an `.eh_frame` data window ([offline.log](offline.log), `coverage.py`). The RE-002 unwind comparison
lists most of the other packets as `not-built` or `other-build`, so its extraction does not reach them.

`extract.py` runs three dex-registry harness builds again with the flags their READMEs give:

| Build | RUSTFLAGS | Objects | Records kept |
|---|---|---:|---:|
| RE-007-node115-dex-registry-identity-batch-9 | `-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=70` | 121 | 17 |
| RE-007-node115-dex-registry-identity-batch-10 | same | 168 | 25 |
| RE-007-node115-dex-registry-identity-batch-12 | `-C save-temps -C symbol-mangling-version=v0` | 168 | 8 |

A compiled function counts for a window when its record has the same compared fields as the node record (frame
digest), its size is the window size, and its code is equal outside relocation fields (the matcher of
RE-002-node115-unwind-data-windows/extract.py, unchanged). The builds overlap, so the 50 kept records name
26 distinct starts; the first build in file order wins for a start. One of them is left out by `register.py`
because another packet already registered its bytes, which leaves 25 FDEs. After: 359 of 576 first-party windows
have their FDE registered; the dependency count is unchanged (66 of 143).

## Method

`register.py` runs RE-002-node115-unwind-data-windows/register.py unchanged, with this packet as its home (records
from `extract/`, shard `dex-registry-unwind-eh-frame.json`, ids `node115-unwind-dexreg-fde-<address>`). It fills
the CIE pointer (P-C), pc_begin (S-P) and LSDA pointer (L-P) from node addresses: C is the node CIE with the
compiled CIE content and personality, S the start of the registered `.text` window, L read from the node FDE.
Everything else is compiled bytes.

**Filled bytes are not compiled content.** The windows have `relocations: null`, so the catalogue counts the 272
filled bytes as equal non-relocation bytes. They were computed from #115 addresses.

## Reproduce

```sh
p=research/work-items/RE-007-i3920-dex-registry-unwind-data-windows
python3 -B $p/extract.py --build-root $TMPDIR/unw   # about 25 min with 3 cargo jobs; needs rustc 1.95.0
(cd $p && python3 -B register.py && python3 -B register.py --check)
python3 $p/coverage.py dex-registry                  # run from the repository root
python3 tools/run_tests.py --only tests/test_dex_registry_unwind_data_windows_115.py
```

`--check` and the test need only the committed files and the node.

## Unknowns and next

- 217 first-party and 77 dependency dex-registry windows still have no `.eh_frame` window. The largest groups by
  evidence packet: exact-copy registrations (27), RE-001-i3920-dex-registry-relocations-wave2 (15), container
  drops (9), RE-004-i3908-p02g-order-core-pretty (9), serde-family-b (8), identity batches 4, 7 and 8. Adding
  their builds to `CARGO` or `SH` in `extract.py` is the next step.
- Exception tables are kept in `lsda.bin` and not registered, as in RE-002.
