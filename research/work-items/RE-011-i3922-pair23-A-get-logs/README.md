# RE-011 · #3922 · Permit deadlines, header blooms and transaction hashes in eth_getLogs

Component `evm-rpc`, Linux x86-64 node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `979e2fa219541d989738686f494d3d5c00d0d557`. Independent Rust, MIT.
[metrics.json](metrics.json) records the input, base and proposed source hashes.
The proposal updates `src/evm-rpc/src/handlers.rs` and
`src/evm-rpc/tests/get_logs_scan_115.rs`. No progress gate requested.

## Evidence

- Change types: non-ui
- Proof of change: The previous server answered -32602 for an absent archive
  range even with zero scan time left. The candidate answers -32000 with
  `execution aborted (timeout = 0ns)` twice, including after permit release.
  [The same HTTP test](before_after.sh) failed against the original and passed
  against the candidate. It uses an empty backend and a six-block query.
- Runtime logs: [Offline output](offline.log), [ELF excerpts](instructions.txt)
  and [interpreter records](vectors.jsonl). Static interpretation only.
- Test results: 25 passed in six test targets. The scan replay passed 32 of
  the original 34 rows and all 36 new rows. The two remaining original inputs
  are outside this backend. Four additional prior slot-decoder tests passed,
  including 43 numeric vectors. The Linux x86-64 test sources passed cargo check.

## Observations

ELF virtual addresses use exclusive ends. The existing
[scan verifier](../RE-011-i3922-get-logs-scan/verify.py) rechecked the
FDEs, call and GOT targets, constants, all 34 original rows, an alternate
hash seed set and five mutations. The poll spans `0x2a2cb70..0x2a2f0c7`.

* A successful permit at `0x2a2d610` preserves its pointer and f64 timeout.
  The clock at `0x2a2d63c` precedes both bloom builders. At `0x2a2dada` a
  null pointer bypasses the next clock read. Otherwise each chunk samples
  `0x5c842e0` and subtracts the original sample via `0x5c84210`. Seconds plus
  nanoseconds divided by 1e9 are compared to the unrounded budget before
  calling the archive at `0x2a2dc3c`. For ordinary finite elapsed times the
  jump at `0x2a2e615` continues on strictly less. Equality converts the
  timeout through `0x64e0f70 -> 0x15ed960` and returns error tag 26.
  The separate branch at `0x2a2dbac` follows the infinity comparison.
* The 16 new timed cases include nanosecond resolution, seconds crossing,
  regression of the injected clock, successive chunks, two missing ranges
  and a negative synthetic permit budget. At 750 ms exactly the scan aborts.
  At 749,999,999 ns it completes. A 0.4 ns budget permits zero elapsed time
  and formats as 0ns when exceeded. A 0.6 ns budget formats as 1ns. A -1
  second budget produced 0ns. Reachability of negative settings is unknown.
* The 20 other cases build on [the sparse header probes](../RE-011-node115-i3922-a/README.md).
  The comparison at `0x2a2de09..0x2a2e341` precedes the indirect collector
  call through `0x64e21c8 -> 0x16bffa0`. Clearing any of the 15 required
  bits prevents the exact matching log from appearing. With all bits present
  the two-alternative query returns both receipts, including a receipt with
  no transaction. Swapped topic positions can pass a bloom and fail exact
  selection. Suppressing a matching oversized log by the header avoids the
  -32008 response. The same log admitted by the header produces -32008.
* In the collector `0x16bffa0..0x16c0596`, `0x16c01cd` compares the
  receipt index to the transaction count at row +0x340. In range it calls
  `0x1756f50` on the 0x150-byte transaction. Out of range `0x16c020a`
  clears the option tag. The tester deliberately supplies incorrect cached
  block and transaction hashes to verify that the archive values win.
* Mutations operate on the interpreter's instruction view only. Forcing
  finite elapsed time down the zero path changed 10 of 36 vectors. Including
  equality in the continue condition changed 8. Treating every transaction
  as absent changed 2. Perturbing only the infinity branch had no effect on
  finite samples. No target file was changed.

## Implementation and interpretation

The server supplies `Instant::now` to the same decoded filter method used
with the deterministic clock. It reads selector 1's timeout after permit
acquisition, converts to a duration only on expiry and releases on every
returned outcome. The HTTP test checks that this path also runs through
dispatch. Timed vector comparisons project decoded log fields or error
codes, messages and data. The remaining cases traverse the HTTP handler.
A successful re-acquisition checks that one granted permit is reusable.
The backend does not model a multi-permit semaphore count.

The handler uses the sparse representation of the repository MIT probe
and shares its bit calculation with the receipt bloom writer. Archived
header blooms are keyed by block hash. If a fixture omits a bloom, the
handler performs exact matching directly. Stored flat log rows supply
receipt and log positions. Matching rows receive the block's actual hash,
timestamp and indexed transaction hash, or JSON null if absent.
Filtering precedes response charging. No claim about I/O savings follows
from the in-memory scan, which still sorts the flat rows.

## Reproduce

Run from the repository root after applying the proposed files. The measured
run used an isolated copy of the crate under `$w/trial/src/evm-rpc` with
local path dependencies and packet fixtures linked. The commands below
use an equivalent fresh target directory. Python 3.12.14, rustc/cargo
1.95.0 (59807616e), aarch64-apple-darwin, GNU objdump 2.47.20260726.
No captured binaries, network or services are required.

```sh
set -eu
p=research/work-items/RE-011-i3922-pair23-A-get-logs
w=$(mktemp -d)
export CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$w/target"
python3 -B research/work-items/RE-011-i3922-get-logs-scan/verify.py
python3 -B "$p/vectors.py" > "$w/vectors.jsonl"
cmp "$p/vectors.jsonl" "$w/vectors.jsonl"
c=src/evm-rpc/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path "$c" --test get_logs_scan_115 --test get_logs_limits_115 --test log_json_115 --test receipt_logs_115 --test handlers_and_routing --test integration
cargo +1.95.0 check --offline --locked --manifest-path "$c" --tests --target x86_64-unknown-linux-gnu
d="$w/target/debug/deps"
rustc +1.95.0 --edition=2021 --test research/work-items/RE-011-i3922-evm-rpc-rebuild-slot-text/checks.rs -L dependency="$d" --extern evm_rpc="$(ls "$d"/libevm_rpc-*.rlib)" --extern global_constants="$(ls "$d"/libglobal_constants-*.rlib)" -o "$w/slot-checks"
"$w/slot-checks" --nocapture
mkdir -p "$w/before" "$w/trial/src"
git archive 979e2fa219541d989738686f494d3d5c00d0d557 src/evm-rpc/src | tar -xf - -C "$w/before"
ln -s "$PWD/src/evm-rpc" "$w/trial/src/evm-rpc"
A="$w" bash "$p/before_after.sh"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

## Limitations

The [existing interpreter](../RE-011-i3922-get-logs-scan/scan.py) supplies
the synthetic clock, permit, range reader, transaction hash accessor,
allocator, context, charge and drop hooks. The target poll, bloom logic,
collector, comparisons and error formatters are interpreted. An exploratory
0.999999999 s timeout reached an unsupported narrow DIV and then a packed
byte comparison during a local follow-up. That case remains unverified
and is excluded from the 36 rows. No interpreter changes are proposed.

The synchronous store cannot represent suspension or a terminating archive
row. A next experiment should resume a pending second chunk and compare the
preserved budget and clock against an uninterrupted read. Contract
execution, transport, persistent block storage, all-handler coverage,
relocation closure and component identity remain open. There is no compiled
body comparison, normalization, two-build identity claim or Linux test run.
