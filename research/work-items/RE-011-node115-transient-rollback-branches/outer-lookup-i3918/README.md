# RE-011 #3918 · evm · address selection on zero rollback

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 54c4f519809f9e7a1abfc5ca6f993586f4aeef36 had the inner erase only
in the physical crate. This adds the preceding mutable lookup in lib.rs.

## Reproduce

From repository root with the locked dependencies cached and work/ present:

```sh
p=research/work-items/RE-011-node115-transient-rollback-branches
m=src/node115-transient-rollback-branches/physical/Cargo.toml
python3 $p/outer-lookup-i3918/replay.py
cargo test --manifest-path $m --offline --locked --release
cargo fmt --manifest-path $m --check
cargo clippy --manifest-path $m --offline --locked --all-targets -- -D warnings
```

## Evidence

offline.log records the toolchain, full FDE, target disassembly and both
clean cargo rustc --release --offline --locked builds with --emit=obj via
inner-remove-i3918/replay.py. Static ELF VAs subtract 0x1000 in .text.
The calls at 0x5be3a0c and 0x5be3355 connect tag 10 to this lookup.
[0x5be2460,0x5be2560) first tests item count at +24. The two multiplies
combine 8+8+4 bytes. Probing compares 16+4 bytes in 64-byte buckets and
returns bucket end minus 40 or null. Address and Slots are inferred names.
tests.log includes empty lookup and all 160 single-bit address neighbors.

## Implementation and comparison

One new complete hashbrown window for controller review under evm.
253/256 raw. Only the actual GOTPCREL at +17 is placed using the seed
slot 0x64dfa78 with RELATIVE addend 0x64ffe90. Both builds give 256/256.
No other masks, calls or vtables. Adjacent slot, each byte and both
length controls fail equality. Inner insert and remove replays also pass.
Seed initialization, nonzero entry reservation and whole ELF remain open.
No gate requested. Next compare the removal caller at 0x5be3340.
