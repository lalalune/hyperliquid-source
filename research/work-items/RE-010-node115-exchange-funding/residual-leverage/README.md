# RE-010 #3919 exchange funding correction and stale leverage

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 5c03735e278e53d954361ab5686127631f058399. From the root run
`bash research/work-items/RE-010-node115-exchange-funding/residual-leverage/check.sh`.
The first offline build lacked secp256k1-sys. Populated the cache with
`cargo fetch --locked --manifest-path src/exchange/Cargo.toml`. No lock change.

## Evidence

Change types: non-ui

Test results: [offline.log](offline.log) includes toolchain, file hashes,
four side values, one detected branch mutation and 11 passing tests.
The base passed its five settlement tests but ended correction immediately
after size accounting and had no secondary state to represent the stale fixture.

Proof of change: [probe.py](probe.py) reuses the [parent](../README.md)
static interpreter, synthetic two-user fixture and helper contracts. It varies
the positive side word at secondary row +8 before the mapper, observing
unrebased ELF VAs. After the size call at 0x4203fdc the unchanged nonzero
position word bypasses notification. Zero reaches 0x44831a0 via 0x4204018.
With stale leverage 7 the store at 0x44832ef precedes division at 0x44833fd
through UINT32_MAX. At 2^32 and 2^63 the store moves to 0x44832dc and
division to 0x44833d6. All four observations show zero before division.
Inverting JE at 0x4204004 drops the notification. Rust now calls the existing
clearinghouse leverage helper and exposes the fault after the write. The
1234 fixture retains balances 76 and 124 and aggregate 1000. Tests also
exercise unchanged zero and an unselected zero key.

Runtime logs: [offline.log](offline.log) retains FDE bounds, calls, disassembly,
state and offline Rust results. No captured execution. The logical zero set
must be populated from live position +4 words by callers. An empty set
models all nonzero words. No native fault handling, scheduler, ABI or
compiled identity claim, no masks or registration, no gate change.
Next trace the effect of interrupted settlement on the enclosing DEX loop.
