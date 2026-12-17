# RE-011 #3918 · transient outer row release

Linux x86-64 evm node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4cc74a76c985e29f77bfa9fa7c66dfb110a9a5f9. MIT. Static ELF and local Rust only.

## Reproduce

Repository root with work/ and cached physical Cargo.lock inputs. Versions in offline.log.
Only the differential executable built from Rust runs. probe.rs is object only.

```sh
p=research/work-items/RE-011-node115-transient-rollback-branches
d=$p/bucket-release-i3918
m=src/node115-transient-rollback-branches/Cargo.toml
python3 "$p/rehash-unwind-i3918/replay.py" >work/old.log
cmp work/old.log "$p/rehash-unwind-i3918/offline.log"
python3 "$d/replay.py" >work/release.log
cmp work/release.log "$d/offline.log"
tail -1 work/release.log | cmp - "$d/body.json"
cargo test --release --offline --locked --manifest-path "$m" -- --test-threads=1
cargo fmt --manifest-path "$m" --check
cargo clippy --locked --offline --manifest-path "$m" --all-targets -- -D warnings
```

## Evidence

Previously Guard reported only reverse distances. release.rs now dispatches
the inner release before the count decrement. The sibling rehash-unwind
packet replays unchanged including its LSDA and register trace. Old rehash.rs
SHA-256 04e36ff7355faaafde37735672382463888cb93053337782f31cf14dc4c924cc.
ELF text offsets equal VA minus 4096. The outer reserve LEA at 0x5be1771
selects [0x5be0fe0,0x5be1017) for the indirect call at 0x5be1096.
Zero mask at +32 skips the pointer load. Otherwise RSI becomes 65 times
mask plus 81, wrapping. Zero size also skips release. RDI becomes the
control pointer at +24 minus 64 times bucket count. EDX is 4 below 16
bytes and zero otherwise. The GOT relative relocation resolves to 0x635de30.
All 165 bytes there match the prior RE-002 jemalloc source link for
_rjem_sdallocx, establishing the sized release interpretation.

## Implementation and comparison

Two builds of the model with a compiler-only row adapter give 52/55 raw,
55/55 placed with only GOTPCREL at +50, no masks. See body.json and
offline.log including wrong slot, 55 bit mutations and both length controls.
An exploratory direct physical hashbrown drop with a custom allocator
gave 54 bytes and omitted the second zero test. The adapter instead
calls the independent model on initialized words. No physical identity claim.
Do not register twice, existing dependency node115-w3-thinlto-rust-core-5be0fe0.

The differential feeds two pending distances and a live control into the
guard, reads the owned physical tuple header under this pinned layout and
observes System deallocation through GlobalAlloc. All 15 requested capacity
cases agree on release count, base and size, with 16-byte allocation alignment
when allocated. No process addresses logged. The 18 synthetic wrap cases
exercise otherwise unreachable flag and skip edges without passing invalid
pointers to an allocator. tests.log covers existing journal and guard tests.
No actual jemalloc execution, full journal identity or gate claim. Next
derive pending controls directly from pre-rehash groups and test first failure.
