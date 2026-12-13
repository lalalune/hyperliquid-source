# RE-010 exchange reserve utilization and equity

The question is whether independent Rust can reproduce both record readers and the number of saturation reports, including on an error return. The reference is Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. All addresses are unrebased ELF virtual addresses. Source base `043140db1f03cf49f10d462436a5f385ad28abb3` plus the local files identified in [validation.txt](validation.txt). The changes affect `src/exchange/src/bole_reserve.rs`, its record tests and the two comparison entries. This packet extends [RE-010 transitions](../RE-010-node115-exchange-transitions/README.md).

## Observations

| Full FDE, end excluded | Rust FUNC | Raw equal | Equal outside relocations | Entry pointer |
| --- | ---: | ---: | ---: | --- |
| `0x369ff10..0x36a003e` | 302 | 290 | 290 / 290 | `0x64e7850` |
| `0x36a0040..0x36a01f9` | 441 | 401 | 401 / 401 | `0x64e7830` |

In the caller FDE `0x2bb98a0..0x2bba0f5`, indirect calls at `0x2bb99e4` and `0x2bb9e1e` use the equity and utilization pointers respectively. Other paired references occur at `0x2c63d85` and `0x2c6445a`. The first reader ends with a return at `0x36a003d`. The second returns at `0x36a01b4` and its last two out-of-line overflow blocks rejoin the main path, ending with a jump from `0x36a01f7` to `0x36a019b`.

The two readers multiply words at +0x40 and +0x58 for the rounded-up borrow amount and +0x60 and +0x78 for the rounded-down supply amount. They divide by 10^14. The second division runs even when the first conversion has failed. The utilization reader combines the error flags before the compare at `0x369ffce`, gives borrow error priority, returns zero on zero supply, rejects an oversized quotient before clamping, and caps the output at 10^14. The error arm writes bytes +0 and +1. The success arm writes byte +0 and the word at +8.

The second reader adds cash to borrow and pending fees to supply. Subtraction at `0x36a0125` can select error 16 before the two fee additions. Each of the four additions has a separate path that calls `0x4524e40` with zero and the same location, then saturates. With both sides saturated the surplus is zero. With positive surplus and overflowing fees, the last addition can report again. The old numeric API dropped the reports. The new `protocol_equity_with_report` exposes them while keeping `protocol_equity_and_solvency_check` available for callers that only need the result.

## Comparison and limits

[utilization.rs](utilization.rs) is a Rust layout experiment using the exchange crate's `ReserveRecord`, share conversions, scale and error codes. The two-stage propagation in the utilization reader gives the full 302 bytes. The separately built `--cfg unpaired` control yields 299 bytes with its first divergence from the paired object at +190. The [raw results](bindings.json) retain that failed body, both complete target bodies, helper digests, every relocation and the corruption controls. [rebuilt.hex](rebuilt.hex) holds the two unmodified Rust function bodies in address order. The probe uses an unreachable payload to obtain an indirect return. Its size and tag 17 are experimental. Only the result fields touched by these readers are characterized.

The 13 normalized fields are each four bytes with addend -4. Five GOTPCREL calls resolve through `0x64dfaf8` to `0x63efec0` and four through `0x64e4ea8` to `0x4524e40`. Four PC32 loads reference `0x6487478`, the target location `l1/src/qtys/impl_wei.rs` line 6 column 1. Rust emits a location in the probe's own source. Those data records differ. No other operand is masked. The helper at `0x63efec0..0x63eff7e` is decoded for the behavioral comparison. The reporting call is contracted at its arguments, with a counter in [report.rs](report.rs). Logging internals, helper identity, the full error layout, the rest of the caller graph and final linking remain open.

[compare.rs](compare.rs) compares the emitted probes against the normal exchange API. [verify.py](verify.py) compares those results, report counts and write footprints against decoded instructions. Each reader sees 2,369 non-faulted cases from the earlier rate suite plus 1,024 combinations of borrow, supply, cash, realized and pending amounts at 0, 1, MAX−1 and MAX. The last group uses unit indices. There were 393 cases with one report, 233 with two and 108 with three. The earlier rate vectors overlap the transitions packet. Forced error tag 2 is not an observed result on these real divisions.

These are two additional relocation-qualified comparisons in the selected 119-FDE inventory. Seven exact extents are now represented across components, including the existing risk and assets comparisons. This inventory does not establish the complete module boundary. The identity milestone remains false. The next adjacent checks are the two yearly-rate readers and the accrual body.

## Reproduction

From the repository root with the locked dependencies cached, run the following offline commands. The verifier checks the archive by default. It builds the release exchange crate once, compiles the probes twice and runs only the independent Rust comparison program. No captured executable is launched.

```sh
U=research/work-items/RE-010-node115-exchange-utilization
python3 -B "$U/verify.py"
(cd "$U" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --locked --offline --manifest-path src/exchange/Cargo.toml --target-dir work/exchange115/build -j 3
cargo +1.95.0 test --locked --offline --manifest-path src/exchange/Cargo.toml --target-dir work/exchange115/build -j 3 --release
cargo +1.95.0 clippy --locked --offline --manifest-path src/exchange/Cargo.toml --target-dir work/exchange115/build -j 3 --all-targets -- -D warnings
```

## Evidence

Change types: non-ui

Test results: [Local versions, source hashes, commands and check output](validation.txt). The repository-wide test run had failures outside exchange. No hosted CI result is claimed.

Proof of change: [Two full comparisons and 38 rejected corruptions](bindings.json), [raw Rust objects by function](rebuilt.hex), [6,786 results with zero mismatches](differential.json).

Runtime logs: [Offline exchange checks and comparison output](validation.txt). No node execution, user data or network access.
