RE-002 node 115: log 0.4.28 NopLogger, its dyn Log vtable and log::LOGGER (issue 11389)
=====================================================================================

- Component `foundation`, dependency `vendored-crates`: all code and data here is upstream `log` 0.4.28
  (MIT OR Apache-2.0), not first-party credit.
- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
  read as data, never executed.

Observations (from `offline.log`)
---------------------------------
- `probe/` is a one-file crate that calls `log::logger()` and its three `Log` methods, built with Rust 1.95.0,
  `lto = "thin"`, 16 codegen units, `-C save-temps`; `extract.py` takes the post-ThinLTO object of the `log` unit.
- The probe's `NopLogger` vtable (48 B: null drop, size 0, align 1, three method slots) is raw-equal to #115
  `.data.rel.ro` 0x6494520. The #115 `.rela.dyn` RELATIVE addends of its slots are 0x4735af0, 0x4735ad0 and
  0x4735ae0, in the probe's slot order enabled, log, flush.
- The three methods are raw-equal to the probe symbols and their #115 FDEs have the rebuilt sizes:
  `enabled` 0x4735af0 (3 B, `xor eax,eax; ret`), `log` 0x4735ad0 (1 B), `flush` 0x4735ae0 (1 B).
- `static mut LOGGER: &dyn Log = &NopLogger` is split by LLVM into `.0` (ZST data pointer, value 1) and `.1`
  (vtable pointer). #115 `.data` 0x64fdbd0 holds the same 16 bytes and its `.1` slot's addend is the vtable above.
  The only rip-relative mov/lea/cmp references to 0x64fdbd0 / 0x64fdbd8 are at 0x4735a03 / 0x4735a0a, inside the
  already registered `log::set_boxed_logger` window (0x47359e0).

Registered
----------
- 3 byte windows (5 B, all raw-equal, no relocations), ids `node115-i11389-log-noplogger-fn-*`, through
  `tools/register_census_delta.py`.
- 2 data windows (64 B, raw-equal file bytes; slot values come from #115 `.rela.dyn` and are checked against the
  probe relocations) in `research/data-windows/dep-vendored-crates-log-noplogger.json`.

Reproduce
---------
`python3 match.py` checks the committed probe output against #115 without building. `python3 extract.py OUT`
rebuilds the probe (needs `log` 0.4.28 in the cargo registry cache) and rewrites `bodies.bin`, `tables.bin`, `probe.json`.

Unknowns
--------
- Other instruction forms reading `LOGGER` were not scanned; the `log::STATE` and `MAX_LOG_LEVEL_FILTER` statics
  are not registered here.
