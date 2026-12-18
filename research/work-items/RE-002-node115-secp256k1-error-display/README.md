# RE-002: secp256k1 `Error` Display in node #115 (0x5c4de90, 318 B)

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Dependency window (`vendored-crates`, published crate `secp256k1`); no first-party credit and no gate change.

## Observations

- The FDE 0x5c4de90..0x5c4dfce dispatches on the `u32` discriminant through a 12-entry relative jump table at
  0x944e18 and tail-calls `Formatter::write_str` (vtable slot +0x18) with one message per variant, for example
  "signature failed verification", "malformed EllSwift value", "couldn't create parity". #115 refers to the
  function from two `.data.rel.ro` slots (0x63f9508, 0x63f9530).
- `harness/` (Cargo, `secp256k1 =0.31.1`, `tikv-jemallocator =0.6.0`, release profile with `opt-level = 3`,
  `overflow-checks = true`, `lto = "thin"`, rustc 1.95.0, `--offline --locked`) compiles
  `<secp256k1::Error as core::fmt::Display>::fmt` to 318 B. All 266 non-relocation bytes equal the target.
  The 13 relocation fields resolve in #115 to the jump table (all 12 entry offsets equal) and to 12 strings
  whose bytes equal the compiled operands (`offline.log`).
- No other FDE in #115 has this masked shape.
- Negative controls in `offline.log`: the body against the neighbouring `LayoutError::fmt` and
  `secp256k1-sys 0.11.0` Display FDEs (length differs), and a body with one flipped byte (rejected).

## Inferences and limits

- `secp256k1 0.30.0` compiles to the same 318 bytes (scratch build, not committed). The node links both 0.30.0
  and 0.31.1 (two `Error` Debug copies are registered), but only one Display body exists, so which release
  this one belongs to is not decided. The harness pins 0.31.1, the release the vendor census prefers.
- The body is unlinked; operands are read from #115 and compared, not placed.

## Reproduce

    (cd research/work-items/RE-002-node115-secp256k1-error-display && sha256sum -c MANIFEST.sha256)
    python3 -B research/work-items/RE-002-node115-secp256k1-error-display/rebuild.py --check
    python3 -B research/work-items/RE-002-node115-secp256k1-error-display/rebuild.py --rebuild
    python3 -B research/work-items/RE-002-node115-secp256k1-error-display/rebuild.py --negatives
