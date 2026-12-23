# RE-010 · CWithdraw entry points in node #115

Action dispatch and handlers, #3924. Linux x86-64 ELF virtual addresses.
Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `064bf01124a451e757d67906794a225ac110e920`. Static analysis only.

How do the three handlers for arm 61 handle a late error, repeated addition
overflow and the optional event? All three full entry functions were missing
from the byte registry at the base. The six call edges and both paths through
each entry are checked in [census.py](census.py) and [replay.py](replay.py).

| Copy | Direct call | Wrapper call | Entry, end exclusive | Raw agreement | Outside relocations |
|---|---|---|---|---|---|
| Central | 0x2bdc39d | 0x2c1677c | 0x2c697a0..0x2c69b6a | 915/970 | 914/914 |
| Timed | 0x55fa299 | 0x553c7f4 | 0x55f52d0..0x55f569a | 927/970 | 914/914 |
| Recording | 0x55fb369 | 0x5548194 | 0x55f56a0..0x55f5aeb | 1053/1099 | 1039/1039 |

## Observations

* The caller rejects amounts at or above 0x0ccc_cccc_cccc_cccc. In the
  callee, a missing +0x80 token returns 0x10a before the amount-zero error
  0x31. The cursor gets a copy of the 20-byte original key, category 4,
  flag 0, two zero indices and a status initially set to 0x1a2.
* The [collectors](../RE-010-node115-exchange-stake-cleanup/) at 0x235a050,
  0x5b7a610 and 0x5b9c890 return a partial array on a product error. At
  0x2c69868 the caller reloads the status. Failure releases any buffer and
  returns the error before summation. Success visits every term. Carry at
  0x2c698db calls 0x4524e40 through 0x64e4ea8 with kind zero and the
  location l1/src/qtys/mod.rs:835:1. The sum saturates. Each later positive
  term reports again, while zero adds silently.
* The buffer is released before the queue call through 0x64e7ea0 to
  0x3c3bbd0. Inputs include the chain byte, original key, amount, total
  requirement and 12-byte clock at +0x60. The chain and staking offsets
  are +0xb9a and +0xd88, or +0x170a and +0x18f8 in the recording layout.
  A rejected queue reply retains all 112 bytes, including the payload.
* Only the successful recording branch at 0x55f59be prepares the capture
  for [0x51fc750](../RE-004-i3908-b12-event-log-amount-and-collect/).
  It passes +0x7c0 and a 56-byte argument with amount, native token,
  owner prefix, +0x90 metadata, key, chain byte and false at offsets
  0, 8, 16, 24, 32, 52 and 53. This establishes the call, independent of
  whether the logger has an active sink.

## Implementation and limits

[withdraw.rs](withdraw.rs) is an independent Rust projection. It uses the
error layout from [exchange-token-action](../RE-010-node115-exchange-token-action/),
the [cursor](../RE-010-node115-exchange-cursor/) layout and Rust's
fallible iterator collection. One build serves both central and timed
copies. The recording build adds the logger and its capture. Type names,
omitted fields and the original compilation graph remain inferences.
The probe's external operations are unlinked boundaries. The replay
substitutes synthetic counts, allocation, reporting, queue replies and
event capture. The interpreter follows the target collector, cursor and
cleanup instructions. Only the new Rust fixture executes as native code.

In `src/action-dispatch/src/accounts.rs` the previous immediate saturating
sum discarded carries. It now stages the products and invokes the optional
`HandlerContext::report_stake_sum_overflow` hook for each carry, preserving
the existing silent default. The regression in `tests/handler_admission.rs`
exercises the actual dispatch path. A fourth product error suppresses all
reports even if the first two terms would carry. The high-level central
handler still models the queue directly. The recording-specific call
is reconstructed here to the logger boundary.

[census.json](census.json) retains the target streams, addresses, masks,
slots, exact differences and unwind information. [bodies.bin](bodies.bin)
contains only emitted, unmodified Rust sections. Only 14, 14 and 15
four-byte ELF PC32, PLT32 or GOTPCREL fields are normalized. Each symbol,
kind, addend, instruction position, linked destination and applicable GOT
binding is checked. The diagnostic path differs between source and target.
CIE, CFA program, personality, LSDA and type references agree under
`tools/unwind_compare_115.py` address normalization. Each byte flip, each
slot substitution and the CIE, CFA and LSDA corruptions must fail.
No raw-identical text, downstream helper equality, whole-ELF layout or
gate change is claimed. The next open boundary is the remaining distinct
handler and caller set in the [expanded inventory](../RE-010-node115-action-entry-inventory/).

## Evidence

Change types: non-ui

Test results: [Checks](tests.log) on the base plus this change. Python 3.14.10, Capstone 5.0.7, pyelftools 0.33, NumPy and Rust 1.95.0 on Linux x86-64. The locked allocator dependency comes from the existing dispatch harness.

Proof of change: [Comparison](offline.log) covers all 3,039 bytes, six callers, two repeat builds per layout and 3,061 corruption checks. [Replay](replay.log) compares 524 cases per entry across all four chains, all four late-product positions and seven returned tags. Digits in traces are count queries, ! is a carry report, q is the queue call and e is the event call.

Runtime logs: [Offline target comparison](offline.log), [synthetic differential replay](replay.log) and [module checks](tests.log). No captured process, network fixture or user data was used.

From the repository root with the pinned artifacts and cached dependencies:

```sh
p=research/work-items/RE-010-node115-cwithdraw-entries
python3 -B "$p/census.py"
python3 -B "$p/replay.py"
make fde-index
python3 -B -m unittest -v tests.test_action_entry_inventory_115 tests.test_action_dispatch_closure_115
python3 -B research/work-items/RE-010-node115-action-entry-inventory/inventory.py --registry
m=src/action-dispatch/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path "$m"
cargo +1.95.0 test --offline --locked --manifest-path "$m" --release
cargo +1.95.0 clippy --offline --locked --manifest-path "$m" --all-targets --no-deps -- -D warnings
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

To regenerate the evidence use `census.py --write`, then
`python3 -B tools/register_census_delta.py "$p"` and `make catalogue`.
The first catalogue attempt on 669beb6a10e stopped at the hash-pin check
before the new rows could be validated. Two existing fp-node-runtime rows
introduced by bdd09ce13ea lacked pins for the records and bodies of
RE-012-node115-small-bodies-03. The hashes used to unblock validation are
the two entries in its [verified manifest](../RE-012-node115-small-bodies-03/MANIFEST.sha256).
No input or window from that packet was modified.
