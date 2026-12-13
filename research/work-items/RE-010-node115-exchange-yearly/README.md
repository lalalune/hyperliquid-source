# RE-010 exchange yearly borrow rates

Can the release exchange crate reproduce the integer and floating-point yearly-rate readers from the 0xb0-byte reserve record, including their error branches and constants?

The target is Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are unrebased ELF virtual addresses. The source is `043140db1f03cf49f10d462436a5f385ad28abb3` plus the local changes identified by hash in [validation.txt](validation.txt). The bounded changes are in `src/exchange/src/bole_reserve.rs`, `src/exchange/tests/reserve_record.rs` and the two comparison entries. Related observations are in [reserve utilization and equity](../RE-010-node115-exchange-utilization/README.md).

## Binary observations

| Reader | Complete FDE | Return | Last branch | Raw equal | Equal outside relocations |
| --- | --- | --- | --- | ---: | ---: |
| Basis points | `0x36a0b30..0x36a0d72` | `0x36a0d06` | `0x36a0d6d → 0x36a0cde` | 550 / 578 | 550 / 550 |
| Binary64 | `0x36a0d80..0x36a0fd6` | `0x36a0f6a` | `0x36a0fd1 → 0x36a0f30` | 558 / 598 | 558 / 558 |

The direct call at `0x38e6830` resolves to the first reader. The indirect sites at `0x2a89978`, `0x2f0f6cc`, `0x55a0c58` and `0x55a1758` use slot `0x64e7198` for the second. Both readers use share and index words at +0x40, +0x58, +0x60 and +0x78. The curve reads use +0x90 and +0x98, then +0x80 or +0x88 on the corresponding branch. The readers have no dependency on the packed timestamp. Utilization errors select zero utilization before evaluating the curve.

At `0x36a0c69`, the comparison with the kink sends equality directly to the output conversion. The lower segment divides at `0x36a0c88` before checking the rate difference at `0x36a0c91`. The upper segment has the analogous order at `0x36a0d1e` and `0x36a0d27`. The two stages truncate separately. Reversed endpoints and arithmetic failures return the selected segment's upper endpoint. The integer function divides the scaled rate by 10^10. The other converts to binary64, then divides by 10^14.

## Reconstruction and controls

The previous exchange implementation exposed the logical reserve and tested the lower span before the first division. `ReserveRecord::yearly_borrow_rate_bps` and `ReserveRecord::yearly_borrow_rate_f64` now read the eight required words directly. They share the curve and utilization arithmetic with the logical view. The branch hints at exact equality and the two segment error returns are a code-generation inference. The original source annotations and real input frequencies are unknown. Removing those three hints in an isolated control gives 575 and 595 bytes. [bindings.json](bindings.json) retains both complete failed bodies, the target bytes and 34 rejected changes to instructions, calls, symbols and constant values.

[verify.py](verify.py) extracts both full Rust FUNCs from `libexchange.rlib` built with the default release profile and with one codegen unit. Both builds agree. [rebuilt.hex](rebuilt.hex) is the unmodified output in address order. Fourteen GOTPCREL fields bind to `__udivti3` through `0x64dfaf8 → 0x63efec0`. Three PC32 fields in the binary64 function refer to `0x451210`, `0x450170` and `0x459378`. All 16, 16 and 8 referenced bytes respectively compare equal to the object constants. Only those 17 four-byte displacement fields are normalized, all with addend −4.

[compare.rs](compare.rs) checks the record and logical methods together. The offline decoder interprets both readers and the division helper's own instructions, compares the integer return and low 64 bits of XMM0, and checks the input memory after each call. The 2,369 non-faulted named, grid and generated inputs overlap the previous transitions packet. A further 8,000 inputs cover 3,625 cases below the kink, 1,000 equal and 3,375 above, with rates including 2^53+1 and u64::MAX. [differential.json](differential.json) records both output digests.

This adds two full rate functions. Nine exact extents now intersect the selected 119-FDE inventory across components. That inventory is incomplete. The remaining reserve paths include the minimum-notional guard, the target-utilization limits and the accrual writer. The division helper's own compiled identity, other callers and the linked executable remain outside this claim. The exchange identity milestone stays false.

## Evidence

Change types: non-ui

Test results: [Offline checks, versions and commands](validation.txt). The full repository run has unrelated failures and is excluded from the passing results.

Proof of change: Rebuild from the repository root with cached locked dependencies. Run `python3 -B research/work-items/RE-010-node115-exchange-yearly/verify.py` to compare the production functions, operand bindings, unhinted control and 20,738 differential results with the archived records.

Runtime logs: [Local comparison log](validation.txt), [raw comparisons](bindings.json) and [result hashes](differential.json). Only the independent Rust comparison program is run. The captured ELF is read offline.
