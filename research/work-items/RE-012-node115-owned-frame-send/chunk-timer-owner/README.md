# RE-012 #3911 | Who owns the timer while a wire chunk is pending?

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 48a8f7dddf86499d3fc654e5899d9e4daa64442b. Independent Rust in
src/node115-owned-frame-send/lib.rs and tests/timer.rs, unchanged Cargo.lock.

## Reproduce

From repository root, cached dependencies, Python 3 with Capstone, GNU
readelf and Rust 1.95.0. No target execution, sockets or system clock needed.

```sh
d=research/work-items/RE-012-node115-owned-frame-send/chunk-timer-owner
python3 -B "$d/owner.py"
bash "$d/trace.sh"
cargo +1.95.0 clippy --offline --locked --manifest-path src/node115-owned-frame-send/Cargo.toml --all-targets -- -D warnings
make verify catalogue-check
```

## Evidence

static.log retains versions, ELF VA bytes (text offset VA minus 4096),
four complete FDE hashes and focused instructions. The write body builds
state at +0x140 via the pointer saved at 0x5ab638e. The paths through
0x5ab64ff and 0x5ab655f resolve to different callees. The later memcpy at
0x5ab6690 installs 0xd8 bytes ending just before +0x218, prior to the
charge at 0x5ab6796. The resumed state reloads the same +0x140 pointer
at 0x5ab5db3 and skips construction (see codec-continuation tables).
A new chunk at 0x5ab6a7a uses +0xb8 and returns to 0x5ab62af.

On cancellation the outer state-three check leads to 0x5a595a7
before wire release. Its callee tests two bytes at +0x220 and +0x21a
relative to the chunk. Those map to body +0x2d8 and +0x2d2. With both
three, chunk +0x98 maps to body +0x150. The resulting call at 0x5a47750
and ordinary cleanup at 0x5ab690d both reach 0x5a52490 with this field.
Three flipped displacements fail these identities. Tag two at the
cleanup entry skips the indirect call through 0x64dfe40 to 0x5ceafd0.
The optional tail dispatch through +0x18 remains indirect.

## Comparison and limits

Before, the external poll callback could only observe blocked writes
and could not manage arming or cleanup (before.log, cargo test --test
timer on base with new test). TimedSender now owns a factory and one
active deadline. It arms before the first write, retains across short
writes and suspension, and releases before the next arm or frame drop.
Injected closures model time. No change to Tokio or blocking policy.

tests.log gives eight passing tests per debug/release profile and
eight ordinary plus eight timed allocator traces each. Timed release
digits 3,1,2 mean timer, wire, owned body. Borrowed bodies lack 2.
Exit 0 is broken pipe, 1 success, 2 zero progress and 3 cancellation.
The separate two-chunk test checks expiry after resume. Strict Clippy
passed. Base make verify passed and catalogue-check reports stale shared
README.md (catalogue.log), outside this change. No native TLS, wakeup,
clock ABI, unwind equivalence, compiled comparison, masks or gate claim.
Next trace the two construction routes and the cleanup tag-two bypass.
