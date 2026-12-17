# RE-010 #3919 exchange right job result ownership

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at fdae4d7086f554b109cbdcac4062e11330638516. MIT. Static observation.

## Reproduce

From repository root with cached crates and versions in offline.log

    d=research/work-items/RE-010-node115-exchange-funding/right-handoff
    bash "$d/run.sh" >work/right.log
    diff -u "$d/offline.log" work/right.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)
    cargo test --offline --locked --manifest-path work/i3919/right-handoff/snapshot/src/exchange/Cargo.toml --target-dir work/i3919/build --test funding_settlement

As in queue-order the isolated git archive resolves two missing path
packages offline before locked builds. Both lock hashes are retained.

## Evidence

Change types: non-ui

Proof of change: queue-order only ran the owner's direct right branch.
Now use its real pop as a source of the outer function and context
pair and dispatch that pair on a second interpreter stack. This
models transfer after dequeue. It does not prove stealing or scheduling.
The nested calls reuse the worker fixture. Inject prior latch 0 or 1
after pop, restore the owner at its next completion check.

ELF VA 0x3b8b9c2 materializes 0x371d950. On this success path it clears
job+32, subtracts the referenced left length from total and passes
two remaining accounts with flag one to 0x3ebf5a0. This selects the
worker budget refresh at 0x3ebf684. The three returned words move
to job+8 after tag one and before the exchange of job+96 with three.
The owner takes 0x3b8bb50 and consumes all 24 bytes beside the saved
left result. Compare the entire 48-byte pair at 0x3ebf72b.

Test results: all 96 physical order and signed payment cases equal
local dispatch through record sorting, saturated residual and final
balances. The existing independent queue-order/ledger.rs driver
receives only IDs and sizes. Debug and optimized results compare
bytewise to the decimal rows in the same format as queue-order.
Five separate byte mutations break take, split flag, result write,
completion and caller copy respectively.

Runtime logs: [offline.log](offline.log) contains FDEs, selected raw
instructions, prior latch, pair hex, queue slots and ledger values.
No target execution. Synthetic TLS, allocation, registry, panic and
memory helper contracts as in the parent probes. No byte identity,
relocation closure, masks, registration or gate claimed. Next resolve
the state-two wake call and its effects before owner consumption.
