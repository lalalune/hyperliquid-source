# RE-004 #3908 — Which spot quantity reaches the terminal journal?

Assets, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c9cdb81d7c67ae8ef98f4b8e4cc0aa0fbf3eab7c. Static ELF virtual addresses.

## Reproduce

From the repository root with work/ present

```sh
d=research/work-items/RE-004-node115-spot-quantity-removal-replay
bash "$d/signal-journal/run.sh" >work/sigfinal25
cmp work/sigfinal25 "$d/signal-journal/offline.log"
bash "$d/removed-trigger/run.sh" >work/trigger26
cmp work/trigger26 "$d/removed-trigger/offline.log"
cargo test --offline --locked --manifest-path src/node115-spot-scalar-conversions/Cargo.toml
```

## Evidence

At 0x2d31455 the scheduler calls [0x2d32af0,0x2d32dde) with
reason 2^63+2. The caller removes via 0x2d2d020 at 0x2d32b38.
On success it branches on the returned side at 0x2d32c3d.
Side 1 in the returned discriminant selects running state
[0x2a81550,0x2a81a68), otherwise the trigger
[0x2a80cb0,0x2a8113f). The first store holds triggers.
The 120-byte view precedes 24 bytes of reason in the detail copied
at 0x2d32d45. The outer account at event +172 is independent of
the stored user at +104. Error 212 reaches 0x2df6730 and skips append.
See offline.log for the full caller, raw samples, stream hash and versions.

## Implementation and comparison

Previously process_indexed_quantities operated on one inner store.
src/node115-spot-scalar-conversions/src/indexed.rs now exposes
journal_terminal_signal on the outer accounts with both stores.
On a shared key the first store wins and the second quantity survives.
The trigger and batch projections share fixed-width stores but take
distinct reason and account inputs. Role names are inferred.

oracle.py joins the first-store and view-units static interpreters.
It runs the signal from entry through return with both removal paths,
checks the exact removed state and metadata pointer at each converter
boundary and supplies the separately interpreted result. It verifies
remaining rows and account counts. Allocation, libc, view lookup,
formatting and panic helpers use the existing models. Single-account
rings, empty links, a preallocated journal and synthetic snapshots only.
The recorded clock is opaque. No captured execution.

## Results and limitations

Two optimized builds agreed on 12 trigger, 6 running and 6 miss cases.
The fixtures include keys 0 and u64::MAX, quantities above 2^53,
infinity and saturated intervals. Each repeats with pair 7 outside
length 7. Both isolated converters hit the pair panic. Rust maps this
to a stop after deletion, before append. Unwinding is untested.
Flips at +128 and +172 and a wrong converter were rejected.
All 22 crate tests passed and removed-trigger reproduced.

The comparison checks active fields only, preserving sentinels in
descriptors, inactive payloads, padding and the unused tail.
No compiled identity measurement, normalization, registry or gate request.
Initial repository checks separately reported tools/gas_auction_price.py
digest drift and stale research/catalogue/components.json.
Next connect the time and quantity decision at 0x2d31338 to this
two-store continuation and verify the surviving row after a shared hit.
