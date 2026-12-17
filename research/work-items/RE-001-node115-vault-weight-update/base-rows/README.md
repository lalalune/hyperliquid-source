# RE-010 #3925 vaults — nonempty base conversion for weight changes

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at fd5e66ec0ee4d7cf8077ec50fe0b6714735f65c2. Partial semantic reconstruction.

## Evidence

Change types: non-ui

Proof of change: The owned amount.rs previously handled empty stores and
delegated all other base rows. BaseFallback::convert_rows now implements
the specialization selected by 0x44a949d. EDX and ECX are both 1.
The 0x3beb980 loop therefore includes every tag and routes to mode 1 of
0x448b800 via 0x64e95d8. Jump table 0x7cf4cc selects 0x448b847,
bypassing the R8B cap at 0x448b86d. Even tag 1 must divide before
replacing the quotient by the positive part of the adjusted product.
Parameters are indexed by unsigned key modulo 10000, stride 96, word 4.
Bounds errors expose the four prior accumulators stored at 0x3bebd38..50.
Reserve is a descriptive name for word 1. The outer caller reads word 0.

Runtime logs: offline.log preserves the caller slice, full FDE bytes with
VA disassembly for loop, tree step and per-row body, relocation checks,
raw dispatch data, example outcomes and counts. Existing static evaluator
tools/vault_base_conversion115.py supplies instructions and synthetic
memory only. No spec function supplies results. Ordered overflow location
codes R/S/U distinguish row, signed and unsigned diagnostics. Stops map
to the unwrap call, bounds call or zero divisor instruction.

Test results: 1536/1536 equal per build across 504 returns, 252 bounds,
528 unwraps and 252 division stops. Ring wrap and leaf/internal trees,
extreme signed products, tag 257, 32/64-bit division and saturation are
covered. Wrong modulus, cap, tag width and clamp changed 1152, 146,
216 and 560 outputs. Both preceding lookup replays reproduced unchanged.
tests.log records the source identities, toolchain and Cargo checks.

## Reproduce

From repo root with Python capstone, rustc edition 2021 opt-level 0 and 3,
and the checked-in lockfile, run

```sh
export PYTHONPATH=tools
p=research/work-items/RE-001-node115-vault-weight-update
s=src/node115-vault-weight-update
for r in base-rows address-probes indexed-amount; do
  python3 -B $p/$r/replay.py | sed 's/ *$//' | diff - $p/$r/offline.log
  sha256sum -c $p/$r/MANIFEST.sha256
done
cargo test --offline --locked --manifest-path $s/Cargo.toml
cargo test --offline --locked --release --manifest-path $s/Cargo.toml
```

No captured execution, code placement, masks, new dependencies or gate
request. Assumes valid sorted stores, returning diagnostics and synthetic
parameters. Panic handling and storage construction are external. Next
connect this specialization through the address caller and test which
later lookups are reached on failures.
