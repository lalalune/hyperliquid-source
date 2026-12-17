# RE-011 #3918 evm · TLS seed on first transient address restoration

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bdff81bce1284c9b5b4bdf698ff15d81d9574725 enabled only hashbrown's
default-hasher, leaving foldhash 0.2.0 without std. Its src/seed.rs
gen_per_hasher_seed then uses a process-wide atomic. The physical Cargo
manifest now enables std on that same locked package to use its thread-local
cell. No new package or copied code. This also enables time and allocation
inputs in the global generator.

## Reproduce

At repository root with work/ present, cached Cargo.lock packages, rustc
and Cargo 1.95.0, Python 3.12 and binutils 2.42, run

```sh
d=research/work-items/RE-011-node115-transient-rollback-branches
m=src/node115-transient-rollback-branches/physical/Cargo.toml
for f in "$d"/*/replay.py; do python3 "$f" || exit 1; done
cargo test --manifest-path "$m" --release --locked --offline
cargo fmt --manifest-path "$m" --check
cargo clippy --manifest-path "$m" --offline --locked --all-targets -- -D warnings
```

offline.log records tls-seed-i3918/replay.py including both fresh release
builds. tests.log summarizes checks including the ordered model differential.
Only independent Rust runs. No captured execution.

## Evidence and comparison

ELF VAs, code file offset VA minus 0x1000. Within the 0x5be3400 owner,
RBX takes RSP at 0x5be37b7. The vacant path at 0x5be3809 reads TLS via
FS and updates the same -0x578 word with the folded product of that stack
address and the previous word XOR 0x13198a2e03707344. The second multiplier
is 0xa4093822299f31d0. The compiled wrapper's +0xad relocation resolves
to the archive's 67-byte helper with matched constants and a single TLS
symbol for both accesses. This is an out-of-line helper locally. The
target delays folding the second product until 0x5be388f and stores the
result at bucket end minus eight at 0x5be3907.

The state check uses GOT 0x64dfa78, pointing to 0x64ffe90. For state
other than 2 the branch saves RDX and RAX in RBX and R13, calls via
0x64e22e8 at 0x5be3b14 and restores both before returning to 0x5be3857.
The same storage pointer appears in the initializer and its generator.
The initializer attempts 0 to 1 after generating six words, spins on
contention and publishes 2 after copying, or returns on observing 2.

Both builds resolve the wrapper's +0x22b symbol to the complete initializer
FDE [0x1770b40,0x1770b92), 77/82 raw and 82/82 after placing PLT32 +10
to 0x1770ba0 and GOTPCREL +17 to 0x64dfa78. No masks. Shifted destinations,
82 single-bit corruptions and both extent changes fail. Controller may
use this as placement evidence for existing node115-vendor-1770b40 only.
No additional window or gate. The 227-byte archive generator differs from
the 248-byte target. TLS layout, runtime values and owner identity remain
open. Next compare the address rehash callback used during reserve.
