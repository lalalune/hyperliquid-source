# RE-010 #3925 vaults — withdrawal share products

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base d1bf6c9619038eb9bc995b14f686edcc279d709c.

## Evidence

Change types: non-ui

Proof of change: src/vaults/src/withdraw.rs uses finite_clamp_i64 for
the dust limit and remaining self equity. Previously a positive infinite
product saturated to i64::MAX. In the gate reached from 0x2c407bf via
0x64e7bc0 the magnitude check after multiplication compares to
0x7fefffffffffffff. Greater values leave a zeroed conversion operand.
This also affects a finite share when multiplication overflows. A finite
out-of-range product still saturates. The separate taken cast is unchanged.

Runtime logs: target.log gives focused GNU objdump bytes at ELF VAs
inside [0x44ab4a0,0x44abfaf). after.log records the two JG to JLE
decoder mutations. Changing 0x44abbe9 alone turns success into 0x2a.
Changing 0x44abdce alone turns 0x10 into success. No capture was run.

Test results: before.log records 112/768 mismatches per build. Now zero,
with both stores, both request modes, leader and follower, finite shares,
largest finite, infinities and NaN. Compare returned fields bitwise and
fee read order using the sibling tag-width probe. Replacing overflowing
shares with 1e10 to give finite saturated products changes 32 follower
and 80 leader results. Both 29-test profiles passed (tests.log).

## Reproduce from repository root

    p=research/work-items/vaults-withdraw-gate-115/share-casts
    PYTHONPATH=tools python3 -B $p/replay.py | diff - $p/after.log
    for mode in '' --release; do
      cargo test --offline --locked --manifest-path src/vaults/Cargo.toml --target-dir work/vault $mode -q
    done
    sha256sum -c $p/MANIFEST.sha256

For before.log use the base Rust, pass 112 to replay.py and omit the
last two mutation lines. Synthetic capacity is supplied independently
to isolate gate behavior. No claim that these extreme states arise in
normal operation. Time, fee, capacity and lock helpers remain hooks.
No compiled match, masks, registration or gate requested. Next bind
the available amount call at 0x44aba41 to its resolved callee.
