# RE-010 #3925 vaults — withdrawal tag widths

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 8448f40c10ea7afa09fc0fee0b0e8d8139fb2503.

## Evidence

Change types: non-ui

Proof of change: src/vaults/src/withdraw.rs now uses the low dword for
the lock bypass and kind-zero product display. The qword saved at
0x44ab4f1 is compared full-width for child fees but read as dword at
both search exits and again after the minimum check. A tag of 2^32+1
skips even an unexpired lock. A tag of 2^32+2 skips children. These are
raw layout probes. Reachability of high bits in valid state is unknown.

Runtime logs: target.log contains GNU objdump ELF VAs from the gate
FDE [0x44ab4a0,0x44abfaf). The caller slot is 0x64e7bc0 at 0x2c407bf
(see RE-010-node115-vault-withdrawal). replay.py uses the parent's
decoder and search with synthetic fee, time, capacity and lock hooks.
The Python spec_gate uses full-width equality and is excluded as oracle.

Test results: before.log shows 32/128 mismatches per profile. after.log
shows zero comparing equity key order, rejection code or all four success
fields at unlock and one nanosecond before, both stores and both modes.
Byte-only and dword-only substitutions change 48 and 16 vectors. tests.log
records both offline builds and 29 passing tests each.

## Reproduce from repository root

    p=research/work-items/vaults-withdraw-gate-115/tag-width
    PYTHONPATH=tools python3 -B $p/replay.py | diff - $p/after.log
    for mode in '' --release; do
      cargo test --offline --locked --manifest-path src/vaults/Cargo.toml --target-dir work/vault $mode -q
    done
    sha256sum -c $p/MANIFEST.sha256

For before.log use the base Rust with the same probe and pass 32 to
replay.py. Static semantics only. No execution of the capture, compiler
byte match, masks, registration or gate. Next check leader reserve casts.
