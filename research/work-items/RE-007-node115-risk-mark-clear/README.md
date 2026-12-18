# RE-007 #3916: node #115 Mark-list clear 0x366cc80 (extent mismatch)

Target: Linux x86-64 `hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `risk`, task RE-007, one bounded unchecked item from issue #3916. All analysis is static and offline;
the captured executable was not run.

## Result and exact scope

The complete `.eh_frame` FDE is `0x366cc80..0x366ce1c` (412 B). The independently authored Rust crate
`src/node115-risk-mark-clear`, built offline with rustc 1.95.0, produces a 405 B `risk_mark_clear` STT_FUNC body.
The window is therefore registered as `comparison_mode: extent-mismatch`: **412 B of measured unmatched
 denominator, zero raw-equal or relocation-qualified credit**. Unequal extents are not aligned, truncated or padded,
and no relocation mask, CFI equality or non-relocation-difference count is claimed. No acceptance gate changes.

The selected static caller evidence is a direct call at `0x447ad3a` in FDE `0x447ab80..0x447aded`, established by
`RE-006-open-interest-gate-115`. The neighboring retain/message packets establish the same template and display
helpers. Owner names and source-level type names below are reconstruction names, not recovered symbols.

## Observations

Coordinates are original ELF virtual addresses. `target.objdump.txt` is the GNU objdump 2.42 export.

- The function reads source byte `owner+0x48`, takes the Mark vector at `+0x18/+0x20/+0x28`, writes capacity zero,
  dangling pointer 8 and length zero before iterating 16-byte rows, and releases the old allocation on both normal
  and unwind paths. This supports the `mem::take` source shape.
- Each row reads only its full u64 asset key. Keys through 9,999 display unchanged; keys through 99,899,999 gain
  100,000; larger keys display `u32::MAX`. The loop appends 24-byte strings at owner `+0x50/+0x58/+0x60` in row order.
- The template at `0x43af28` is `Missing price, keeping old {} price asset={} oracle_kind={}`. The hardcoded kind
  byte is 1 (`Mark`). Relocation-selected display helpers are `0x35c2d20` (source), `0x46f3b70` (u32) and
  `0x3d66320` (kind). The format and grow calls remain explicit target referents, not bodies claimed here.

## Reconstruction and negative results

The committed source uses `mem::take`, a loop-local `OracleKind::Mark`, the observed mapping and direct
`format!(...).push(...)`; tikv-jemallocator 0.6.0 reproduces the zero-flags sized-deallocation shape. Five Rust tests
cover owner offsets, display labels, empty input, source/kind independence, every mapping boundary and row order.
These are source-level checks, not target equivalence.

`variants.tsv` records four builds (411, 402, 404 and 405 B). They reject the system allocator, promoted-static kind,
borrowed-source and earlier mapping forms as identity candidates. The committed 405 B form still differs from #115
in register allocation, basic-block placement and the second mapping comparison; the issue's earlier 398 B lead was
not reproduced and is not claimed. `verify.py` rejects a shifted non-FDE target start and detects body corruption;
the focused unittest also mutates `bodies.bin` and requires failure. `python3 tools/byte_window_overlaps.py` must
print nothing after registration.

## Reproduce

```sh
cargo +1.95.0 test --offline --locked --manifest-path src/node115-risk-mark-clear/Cargo.toml
python3 research/work-items/RE-007-node115-risk-mark-clear/verify.py --report
python3 research/work-items/RE-007-node115-risk-mark-clear/verify.py --rebuild
python3 -m unittest tests/test_risk_mark_clear_115.py
python3 research/work-items/RE-007-node115-risk-mark-clear/register.py
make catalogue
python3 tools/byte_window_overlaps.py
make catalogue-check
sha256sum -c research/work-items/RE-007-node115-risk-mark-clear/MANIFEST.sha256
```

`offline.log` retains the actual final Linux build commands and outputs. `current-main-checks.log` records the final
checks on base `c6cd5e6279e63f0b61831b1c7342633c168ce3e3`. Toolchain: rustc/cargo 1.95.0, Python 3.12,
GNU objdump 2.42. Dependencies are locked and patched to the repository's existing vendored copies; no submodule
revision is changed.

## Limitations and next step

This is one function candidate, not clearinghouse/risk completion. The concrete original owner/type names, fields
outside the modeled 0x68-byte prefix, allocator internals, exact unwind/CFI equivalence and caller behavior remain
open. No data sections, vtables, integrated-node linkage or whole-component denominator are added. A future change
must close the seven-byte extent gap and all non-relocation bytes before requesting identity credit, then compare
relocations and unwind rows.
