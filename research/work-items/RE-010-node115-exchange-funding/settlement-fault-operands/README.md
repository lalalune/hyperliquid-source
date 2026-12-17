# RE-010 #3919 exchange settlement fault operands through panic formatting

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c324f30f44201e7b4f41944f8d356c2606cddfea. Replay from repository root

    p=research/work-items/RE-010-node115-exchange-funding/settlement-fault-operands
    bash "$p/check.sh" > work/operands.log
    cmp "$p/offline.log" work/operands.log

## Evidence

Change types: non-ui

Proof of change: [Compact fault cases](../compact-fault-frontier/README.md)
stopped at the calls. RE-001-node115-loc-edge-4205d82 identified one sign
branch. [trace.py](trace.py) checks six branches in the complete settlement
FDE at ELF VA 0x4205370 and three in the independent [Rust probe](notional.rs).
The untimed JNO at 0x4205ad6 falls through to a jump on overflow. Both
overflow paths and both negative-price tests load position_map.rs 274:61
and reach Option unwrap failure via 0x64df830. Both unsigned bounds tests
load oracle/oracle.rs 438:18 and reach panic_bounds_check via 0x64df620.
The Rust locations differ as expected. The checked conversion and multiply
are a compatible explanation, without claiming original source identity.

Test results: Two linked builds identical. Five full FDEs compare equal
after excluding only nine four-byte RIP displacements, 378/414 bytes
retained. Resolve every excluded operand separately through the local
symbol table and native RELATIVE entries or literal bytes. The bounds
handler 0x1680cbf uses a 55-byte format stream, decimal Display 0x1689420
with the 200-byte digit pair table and panic_fmt 0x1680e80. The range
handler 0x1680c10 uses 43 literal bytes and panic 0x1680e60, reaching
the same panic_fmt. Shifting either data pointer (bounds template
or digit table), the decimal function or the panic-to-panic_fmt destination
by one was detected.

Runtime logs: [offline.log](offline.log) includes compiler and tool versions,
hashes, raw FDEs, location records, literal bytes, resolved edges and
half-open masks per body. Offline ELF analysis only. Independent MIT probe,
rustc sysroot MIT OR Apache-2.0, no Cargo dependencies. Existing node115-std
registrations cover all five helpers. No new window, gate or whole-user
match requested. Terminal pad_integral and rust_begin_unwind addresses
are checked as edge destinations only. No unwinding or panic execution.
Next compare live record cleanup on the two exceptional exits.
