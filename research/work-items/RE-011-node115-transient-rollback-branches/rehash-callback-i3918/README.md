# RE-011 #3918 evm · transient address rehash callback

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c0fbb99326e1f2aea8b59765c9c11af639b38cd4 used hash_one inline at
outer reserve. The physical crate now shares a separate address writer
across the growth loop and in-place rehash path. This independently
tests the pairing in RE-002-node115-hashbrown-revm-context-link using
the actual transient Rust types and callers without a nearest-FDE choice.

## Reproduce

Run at repo root with work/ present, cached locked packages, Rust/Cargo
1.95.0, binutils 2.42, Capstone 5.0.7 and Python 3.12.

```sh
d=research/work-items/RE-011-node115-transient-rollback-branches
m=src/node115-transient-rollback-branches/physical/Cargo.toml
for f in "$d"/*/replay.py; do python3 "$f" || exit 1; done
cargo test --manifest-path "$m" --release --locked --offline
cargo fmt --manifest-path "$m" --check
cargo clippy --manifest-path "$m" --offline --locked --all-targets -- -D warnings
```

offline.log captures this replay and tests.log summarizes prior replays
and default tests. Only independent Rust runs. Code offsets are ELF VA
minus 0x1000. No captured execution.

## Evidence and comparison

In reserve FDE [0x5be16e0,0x5be1b1b), 0x5be1702 adds the requested
count and branches on carry. At 0x5be172d the effective capacity is
halved. Unsigned below or equal at 0x5be1733 takes the in-place path.
At 0x5be176a LEA loads RDX with the callback. The 0x5be177d call
enters 0x5be0cb0 which saves RDX at stack +8 and calls through it at
0x5be0db9. The callback selects control base minus 64*(index+1).
Both 0x5be195a and 0x5be1b5f call 0x5be2e00, with seed storage via
0x64dfa78. Local address_entry selects the reserve symbol via +0x149.
That reserve's PC32 +0x92 selects the callback and PLT32 +0x256 names
the same address writer as the callback. The caller selects the writer
independently of the callback bytes.

Two isolated builds omit only hashbrown inline-more in a temporary
manifest to expose the closure. The production manifest stays fixed.
For [0x5be1b20,0x5be1b9c) the 124-byte raw callback SHA-256 is
0992d0daad8cbecda8399276c7190e6ff02002f0b354c9c12273a87006e28d53.
119/124 raw, 124/124 after placing GOTPCREL +0x29 to 0x64dfa78 and
PLT32 +0x40 to 0x5be2e00 with signed PC bias four. No masks. An
adjacent seed slot, substitution of slot-key writer 0x5be2d40, both
extent changes and 124 bit corruptions fail.

## Results and limits

Seven Rust tests pass in both builds. The new fixture puts 28 addresses
in a single probe cluster regardless of seed and creates tombstones by
synthetic outer removal. Tag 10 retains empty addresses in normal use.
Reserving one with 13 live restores capacity 28, while 14 live grows to
56. All retained slot values and all deleted misses are checked.

Controller candidate evm/hashbrown 0x5be1b20..0x5be1b9c if still
unregistered. Count once across RE-002 and RE-011. No gate. Default
reserve size changed from 1720 to 1869 bytes. The isolated build gives
986 versus 1083 target bytes. Its writer is 174 versus 171. Neither
helper is an identity claim. Next isolate why the address writer emits
different prefix-buffer branches than the registered array hash body.
