# RE-008 · #3926 · Timer construction and six consensus registrations

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `026d6a299`. The [earlier comparison](../RE-008-i3926-signing-admit-timer-115/README.md)
contains seven bodies. Only signed block admission at 0x2786870 was
registered on this base. This batch reconstructs the timer in the consensus
crate and checks the other five missing registrations against fresh builds.

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) records the original offline
build failure, two fresh builds of all three Rust units, placement checks,
mutation controls and the locked consensus crate tests.

Proof of change: [Timer](../../../src/node115-consensus/src/timeout_flow/timer.rs),
[tests](../../../src/node115-consensus/tests/timer_construction.rs),
[object comparisons](records.json), [unlinked Rust text](rebuilt.hex).

Runtime logs: [Rust tests and static comparison](validation.txt).
The temporary library is never loaded. No node execution or chain data.

## Results

| Entry | Bytes | Raw equal | Equal outside RELA | Placed fields |
|---|---:|---:|---:|---:|
| Timer constructor 0x4eca5d0 | 604 | 560 | 560/560 | 11 |
| Signer 0x57e8bd0 | 362 | 353 | 346/346 | 4 |
| Peer admission 0x2786720 | 321 | 313 | 313/313 | 2 |
| Status admission 0x2786d60 | 296 | 268 | 268/268 | 7 |
| Packed time writer 0x4eca830 | 290 | 284 | 282/282 | 2 |
| Packed time size 0x4eca960 | 290 | 284 | 282/282 | 2 |

All 2,163 bytes agree after placement, including the 28 actual RELA
fields. The 425-byte owned block wrapper serves as a seventh control
and contributes zero new bytes. The distinct borrowed front end at
0x57e8970 is still open. Only the timer adds a whole FDE to the
deduplicated closure-packet set.

## Observations and limits

The [timer handoff](../RE-008-node115-timer-record-handoff/README.md)
pins the constructor slot 0x64e87d8 and both incoming binary64 constants.
The constructor converts seconds before calling the scheduler at
slot 0x64e13a0. The return is moved into a separately allocated 112-byte
payload. The initial result stores duration, pointer and a cleared byte.
The tests move two records with non-Unpin sleeps, check distinct addresses
and single releases, compare rounding boundaries with the independent
timer conversion crate and verify invalid inputs never reach the scheduler.
The [probe](probe.rs) leaves the scheduler and destructor opaque.
The role of the final byte beyond initialization remains open.

The original locked comparison needs tikv-jemallocator, absent in the
local offline registry. The [verifier](verify.py) substitutes the existing
[batch 8 allocator ABI](../RE-008-node115-consensus-identity-batch-8/allocator.rs)
for the signed unit's global allocator declaration in a temporary directory.
The new timer uses the same boundary. The packed time unit reuses the
prior Rust writer and encoder. No imported evidence is edited. The verifier
requires two independent compiler runs to agree on every body and RELA
and compares each fresh section to the prior unlinked section. It uses
the previously recorded destinations for S + A - P, validates both timer
Locations including the file pointers, checks the dynamic imports and
RELATIVE slots, and rejects one opcode mutation per body and a redirected
field at every relocation. The evidence file contains only fresh compiler
sections for the six new registrations. These are relocation-qualified
comparisons. Helper equivalence, allocation internals, linker placement
and the complete consensus identity gate remain open.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-10
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make catalogue && make verify test catalogue-check
```
