# RE-007 #3916 • part-risk-01 • spot reconciliation

Linux AMD64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b7afab26968638c5f50e58fd5f8796fe725a398a. This extends the
RE-007-node115-spot-clearinghouse-accounting packet at the excess branch.
Of 16 modules and 19 local Cargo dependencies exposed by clearinghouse,
this change concerns the local spot_clearinghouse module. Its allocation
pass uses the local compute_pro_rata_allocations and saturating_floor_u64.
The parallel margin_user_state allocation model does not handle reconciliation.

## Observed

The verifier reads three PC-relative FDEs from .eh_frame, checks their
common CIE encoding, hashes the unmodified extents and decodes each linearly.
offline.log records selected instructions in Intel syntax and raw bytes.
0x3bfbc83 loads 0.01 before 0x3bfbc96 calls 0x3bfd3c0. This function
saves xmm0 at rsp+0x28 and calls 0x3d5e540 at 0x3bfd4d6.
After a successful nonempty result, 0x3bfd51f subtracts the accumulated
amount from the target. No borrow goes to 0x3bfd848 before any fraction test.
Otherwise 0x3bfd530 computes the positive difference in r13 and stores it
at rsp+0x138. Both UCOMISD/JB pairs jump on below or unordered to
0x3bfd85b, copying r13 to rax. The nonzero path passes the saved difference
to the formatter using the literal at 0x4424b7 and writes tag 0x109 on
the ordinary return path. An exhausted trim loop joins at 0x3bfd85e.

## Interpretation and limits

Invalid fractions skip trimming. The existing DistributionInvariant variant
preserves the formatted remainder in wei. RatioOutOfBounds still applies
to the separate holder-ratio check in the Rust allocation model.
One holder of weight 1 gives 1/1 at 0x3d5e63b. The target conversion and
multiply at 0x3d5e66e..0x3d5e673 yield exactly 2^54 and 2^60 for targets
one and 37 wei below those powers under round-to-nearest binary64.
Both fit signed truncation at 0x3d5e695. This supplies positive excess
without injecting an inconsistent intermediate state. Tests cover 20 calls
including 1.01, its next float, nonfinite values, both zeros and no excess.

The traced genesis caller supplies a valid constant. Reachability of invalid
fractions from other callers is unknown. This is a static branch comparison,
with inferred Rust names and error mapping. No captured execution, formatter
implementation proof, full CFG equivalence, compiler identity or new byte
credit. None of the 16 supplied lead starts fell in catalogue windows on
the base. The three logged extents remain semantic leads only.

## Evidence

- Change types: non-ui
- Test results: Linux x86-64, rustc 1.95.0. Run from repository root on the packet revision.

```sh
make doctor
make verify
python3 research/work-items/RE-007-node115-part-risk-01-proof/verify.py
cargo +1.95.0 test -j 2 --offline --locked --target-dir work/risk01-target --manifest-path src/clearinghouse/Cargo.toml
(cd research/work-items/RE-007-node115-part-risk-01-proof && sha256sum -c MANIFEST.sha256)
```

- Proof of change: For the baseline, apply only tests/spot_clawback_115.rs under src/clearinghouse to the base and append `--test spot_clawback_115` to the Cargo command. before.log shows the wrong error and exit status was 101. Both tests pass after the change. The verifier independently flips each JB to JAE in an in-memory instruction copy and requires rejection.
- Runtime logs: before.log contains the failing test excerpt. offline.log is verifier stdout including focused Rust results. suite.log contains the full crate run summaries (85 passed) and existing dependency warnings. Repository-wide tests are left to integration.
