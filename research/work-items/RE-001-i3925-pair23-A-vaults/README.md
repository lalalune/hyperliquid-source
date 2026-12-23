# RE-001 #3925 · When does max_withdrawable report signed overflow?

Component `vaults`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `979e2fa219541d989738686f494d3d5c00d0d557`. The relevant paths
remained unchanged at `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`.
Independent MIT Rust in `src/vaults/src/{lifecycle,withdraw}.rs`.
The fixture and integration test are `src/vaults/tests/ledger_cap_115.{tsv,rs}`.

## Observations

`sites.log` preserves selected instructions in ELF virtual addresses.
The gate tests a full word at 0x44ab4f6, adds a child with JO at
0x44ab6f5 and calls through 0x64e4ea8 at 0x44ab752 on overflow.
The call at 0x44aba41 through 0x64eaae0 enters the cap at 0x44abfb0.
The cap checks a dword at 0x44abfdb and can walk children again.
An overflowing add at 0x44ac1dd reaches 0x44ac241. Both sites call
0x4524e40 with the same location 0x648b9c0. The cap subtracts at
0x44ac44c and 0x44ac4d2. Their respective JO paths saturate and
call 0x4524e40 at 0x44ac5cd and 0x44ac5f4 with location 0x648ba50.
The signed minimum and zero floor occur at 0x44ac540 and 0x44ac549.

## Interpretation and comparison

The traces use C for child sum, F for follower equity and R for leader
reserve subtraction. These names describe call sites, not external log
messages. At base i64::MAX, child 1 and stored leader fraction -1,
the cap returns zero and reports CFR. The gate reports CCFR before
rejecting with tag 14. An early return for a nonpositive user share
lost both subtractions. These signed and nonfinite cases are synthetic
storage controls. Admission of such fractions on chain is unproven.

The new standalone ledger helper reads equity before checking membership.
The gate now calls that helper and emits diagnostics in observed order.
The old pure arithmetic API still discards events. Adding variants to
`WithdrawDiagnostic` can affect downstream exhaustive matches.

`replay.py` uses the existing gate interpreter and ledger-cap hooks.
It checks both FDEs and relocation targets, runs the cap directly and
through the gate with deque and tree fixtures, and records amount,
status and ordered overflow sites. The cap reached 268 of the 382
instructions counted by RE-001-node115-vaults-behavior-vectors across
these rows. This includes previously measured instructions. The hooks
supply equity, base conversion, timing, late availability and logging.
A ledger with empty position, held and third stores realizes the supplied
signed starts in Rust. A single eligible time suffices for this comparison.

The baseline emitted no diagnostics and matched all gate statuses, missing
42 of 114 gate traces. Both new builds passed 114/114 gate statuses and
traces plus 114/114 standalone caps and traces. The three in-memory JO to
JNO controls changed 112, 57 and 57 rows respectively. See `baseline.log`,
`oracle.log`, `inputs.log` and `tests.log`. Build paths and timing are omitted
from the focused test log. No captured executable ran.

## Reproduce

From the repository root with versions in `inputs.log` and GNU objdump,
use a fresh scratch directory under work.

```sh
p=research/work-items/RE-001-i3925-pair23-A-vaults
export CARGO_BUILD_JOBS=1
PYTHONPATH=tools python3 -B "$p/replay.py" src/vaults/tests/ledger_cap_115.tsv | diff - "$p/oracle.log"
bash "$p/baseline.sh" work/vault-cap-base src/vaults/tests
for flags in '' --release; do
  cargo test --offline --locked --manifest-path src/vaults/Cargo.toml --target-dir work/vault-cap $flags --test ledger_cap_115 --test max_withdrawable_115 --test withdraw_gate_115 --test lifecycle_limits_115
done
objdump -d -Mintel --start-address=0x44ab4a0 --stop-address=0x44ac60e artifacts/node/115/hl-node
shasum -a 256 -c "$p/MANIFEST.sha256"
```

The host tests cover behavior only. No compiled identity comparison,
normalization, new registered window, physical-node validation or gate
change. The remaining cap paths, diagnostic internals, distribution,
signed-block lifecycle, restart and full component identity remain open.
Next test deeper child trees and lazy fallback initialization.
