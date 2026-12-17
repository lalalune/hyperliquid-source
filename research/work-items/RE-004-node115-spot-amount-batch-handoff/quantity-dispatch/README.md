# RE-004 #3908 — does the second lookup see the just-updated quantity?

Assets, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 67842f22d038f7cd127c5effc9f16da4f759eeab. Independent MIT Rust
src/node115-spot-scalar-conversions/src/lib.rs.

## Reproduce

From repository root run
`bash research/work-items/RE-004-node115-spot-amount-batch-handoff/quantity-dispatch/replay.sh`.
Linux x86-64, default linker, versions and hashes in offline.log. Compile
check.rs against base at opt 0 to reproduce before.log. Synthetic data
only. Uses sibling quantity-accumulation and quantity-threshold oracles.

## Evidence

Change types: non-ui
Proof of change: base offered separate projections. dispatch_quantities
joins event routing, conditional paired updates, repeated key selection,
mixed signedness time ordering and the final dispatch argument.
Test results: 4096 cases per store per build at opt 0 and 3, 6 Cargo tests.
Runtime logs: offline.log and the caller dump in ../quantity-accumulation/offline.log.

ELF text offsets are VA minus 4096. In the 0x2d301b0 FDE, R15 and RBX
save key and account. The carry-clear BT path enters 0x2d30419 directly.
Tag 418 restores them even on overflow (0x2d30400 and 0x2d30414).
Both paths call 0x2d30eb0 with the same owner and account. Both functions
call 0x2dba200 on owner+24 then 0x2423d30. Under stable lookup results,
the forwarded key selects the same 104-byte value. Tree stride 104 and
ring stride 112 with eight-byte key prefix lead to R12 at 0x2d30fda.
0x2d31122..14f compares candidate time to context +96 as signed dword,
then two unsigned dwords. Equality retains the first candidate. Earlier
times go through an additional helper sequence. The selected bytes feed
both the stored time and the queue entry.

## Implementation and comparison

Seed 3908. Static integer flow through aggregate and register handoff,
then second tree search and split ring search on the forwarded key.
The INC substitution models its numeric result where CMP overwrites
flags. Target-derived threshold projection supplies the active payload.
Each Rust store is checked for route, all 104 value bytes, adjacent
values and active argument bytes. No masks or compiled-body claim.

## Results and limitations

Per variant 216 misses, 1941 aggregate paths (1105 unchanged amounts),
1112 bypass paths and 827 conversions. Stale amount changes 162 actions.
Unsigned first word changes 922 time choices, signed tails change 1533.
Conversion numeric details are tested separately by quantity-event.
Time helpers are supplied inputs. Account resolution, diagnostic effects
and final callee mutations remain open. No gate or placement requested.
Next trace 0x2d32af0 with tag 0x8000000000000002 for removal effects.
