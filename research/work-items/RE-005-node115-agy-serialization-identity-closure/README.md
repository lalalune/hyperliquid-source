# RE-005 node #115: unified `serialization` identity-gate closure

- **Component:** `serialization` (issue #3907, audit #3929).
- **Target:** Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Static analysis only:** the target binary is read as data and never executed.
- **Gate update:** flips `serialization.gates.identity` in `research/progress.json` to `true` (`4/4` full-scope gates complete).

## Closure Summary

This packet independently audits and ties together all six acceptance pillars required to close the `serialization` `identity` gate on node #115, matching the standard established by `constants` (`RE-015-node115-constants-denominator`):

1. **Audited Denominator & Scope Reconciliation (`total_function_windows = 192`):**
   - `RE-005-node115-serialization-codec-closure` establishes the closed 337-function fork-codec inventory and partitions it cleanly (`192` first-party `serialization` = `101,429 B`, plus `70` consensus, `16` transport, `13` node-runtime, `45` library).
   - `RE-005-node115-serialization-scope-reconciliation` reconciles all 209 mapped-inventory functions against the 192-function closure with **0 unattributed gaps** and **0 first-party `serialization` windows outside the 192**.
   - Every one of the 192 first-party windows and 54 dependency-lane windows (`23 rust-core` + `31 vendored-crates`) matches an exact `.eh_frame` FDE extent in `#115` with zero overlaps and verified `target_body_sha256`.

2. **Code Identity (`192/192` raw-equal, `101,429/101,429 B`):**
   - All **192/192 (100.00%)** first-party `serialization` functions are registered raw-equal (`raw_equal_bodies = 192`, `normalized_only_bodies = 0`).
   - `RE-005-node115-bincode-fork-cgu-100pct-identity` live-rebuilds all 19/19 `z_forks/bincode-fork` CGU FDEs (`7,575 B`) with `rustc 1.95.0` ThinLTO + `tikv-jemallocator`.

3. **Relocation Audit & Call-Target Closure:**
   - `RE-005-node115-serialization-relocation-fields` and `RE-005-i3907-serialization-call-bindings` bind all relocation fields across the 192 functions.
   - `RE-005-node115-serialization-relocation-audit` validates every PC-relative / relocation field across all **192/192** windows against Capstone disassembly, ELF relocation types, `.rela.dyn`, destinations, and 7 corruption controls (`0` problems).
   - `RE-005-node115-serialization-call-target-closure` resolves all **1,215** outgoing edges to **333/333** registered targets (`277` raw-equal + `56` relocation-only, **0 unregistered**; counts after the call-target rerun c1556323a4, which made the one serialization-owned target 0x24e8860 raw-equal; the 56 relocation-only targets are owned by other components) and all **44/44** `.got` slots (`42` `R_X86_64_RELATIVE` functions + `2` glibc imports `memcpy`, `memcmp`).

4. **Data, Jump Tables & Vtable Identity (`.rodata` & `.data.rel.ro`):**
   - `RE-005-node115-serialization-data-references` confirms **113/113 (100%) `.rodata`** and **27/27 (100%) `.data.rel.ro`** destinations referenced by the 192 functions are covered by registered data windows across `RE-005-node115-serialization-fork-cgu-data`, `RE-005-i3907-serialization-dispatch-tables` (**25/25** indirect jump tables / 168 switch cases + 26 literals), and `RE-005-i3907-serialization-diagnostic-objects` (33 literals, 12 panic `Location`s, 48-B `PadAdapter` vtable with all 3 method slots, 5 path strings).

5. **Unwind & Exception-Table Identity (`.eh_frame`, `.eh_frame_hdr`, `.gcc_except_table`):**
   - `RE-005-i3907-codec-unwind-replay` verifies **246/246** (`192/192` first-party + `54/54` dependency) `serialization` functions for exact FDE extent, `.eh_frame_hdr` search-table entry, CIE, Rust personality, CFA program (`exact` or 4-byte terminal `DW_CFA_nop` object-end padding), and all LSDA exception tables (call sites, landing pads, action chains, and exception specs). Separately, `RE-005-node115-serialization-unwind-records` compares the compiled-side FDE and LSDA of each of the 192 functions with #115: 192/192 equal, 0 padding rows, 0 call-site rows.

6. **Explicit Bounds & Limitations:**
   - Normalization/placement bounds are preserved explicitly: placed relocation fields use observed `#115` destinations validated by `RE-005-node115-serialization-relocation-audit`; `.eh_frame_hdr` global ordering and a single whole-node ELF link remain out of scope for per-component closure.
   - Codecs completely inlined into non-codec callers with no fork `Location` or codec edge remain outside the static codec-closure boundary, as documented in `RE-005-node115-serialization-codec-closure`.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-agy-serialization-identity-closure/verify.py --check --self-test
(cd research/work-items/RE-005-node115-agy-serialization-identity-closure && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_agy_serialization_identity_closure_115 -v
```
