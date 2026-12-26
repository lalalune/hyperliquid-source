# RE-001 #3914 · BOLE access and simulation entry

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, exclusive ends. Static interpretation only.

## Question and findings

Does the simulation at `0x55defd0` apply the full access policy of
`0x451d1c0`? The latter is the [inventory's unassigned callee](../RE-001-node115-l1-shared-binary-inventory/calls.tsv)
from [the capped attempt wrapper](../RE-001-node115-bole-three-attempts-with-caps/).
The answer at entry is no. Both check enabled at Exchange +0x7bc.
The byte at +0x7bd additionally disables borrow and withdrawal. Denial
returns tag 10 from the access check and zero from the simulation.
For enabled operations past those checks, the results are as follows.

| Operation | Full check via 0x7d36f8 | Simulation entry via 0x927af8 |
|---|---|---|
| 0 borrow | 5 if +0x7ba is set, else 13 | proceeds |
| 1 supply | 6 if +0x7bb is set and the reserve is absent or its word at +0x48 is zero, else 13 | proceeds |
| 2 repay | 13 | proceeds |
| 3 withdraw | 13 | proceeds |

The operation names and liquidity interpretation follow the
[dispatch reconstruction](../RE-010-node115-borrow-lend-dispatch/).
The full check uses R8 = Exchange +0x670. The interpreter follows its
returns in `0x451d1c0..0x451d2fe` and the actual tree and ring searches
at `0x35bf460` and `0x4556410`. The simulation is bounded by its FDE
`0x55defd0..0x55e16ca`. We stop before `0x55df078` on success or follow
`0x55e12e6` through return on denial. Passing this gate says nothing
about the success of the subsequent simulation.

[Vectors](vectors.tsv) cover the four operations, 16 combinations of
canonical booleans (low bit first in address order), and four fixtures
per layout with token 42. Negative one denotes absence. The lookup
column records whether a search helper ran. The [Rust test](../../../src/l1-shared/tests/bole_access_115.rs)
checks every row against [the shared guards](../../../src/l1-shared/src/state_guards.rs).
[Dispatch](../../../src/action-dispatch/src/account_preparation/borrow_lend.rs)
still loads its token row before calling the guard. The lazy lookup
expectation applies only inside the full access check.
Five independent decoder changes reverse three branches, change the
result tag or move the liquidity read. All produce differences.

## Separate selector in user_state.rs

In the 9,763-byte FDE at `0x2bb7270`, `0x2bb7362` spills the byte
from RDX +0x59 to RSP +0x3c. Six consumers reload it and branch via
signed offsets relative to `0x60920c`. For selectors 0 through 3
the destinations are `0x2bb8e9d`, `0x2bb7bcc`, `0x2bb8ead` and
`0x2bb8eef`. [The log](offline.log) gives all six branch PCs.
We interpret the spill and each consumer in isolation. Reachability of
every combination and the meaning of this selector are open.

## Limits and reproduction

The live inventory in the log is from `abef5b56884`. These checks
supply no new compiled window, data placement, ownership transfer,
or gate credit. The tables are read from the target. There are no
comparison masks. No claim covers noncanonical flags or invalid tags.

Run at repository root with Python 3.12 and Rust 1.95.0.

```sh
D=research/work-items/RE-001-i3914-bole-access-115
python3 -B "$D/verify.py"
(cd "$D" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/l1-shared/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission
python3 -B research/work-items/RE-001-node115-l1-shared-binary-inventory/l1_shared_inventory.py --live
```
