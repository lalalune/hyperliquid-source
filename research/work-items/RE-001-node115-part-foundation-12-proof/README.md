# RE-001 #3906 Foundation worker 12 — poll retry record lifetime

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base inspected and tested with the new example and packet on
`0c37eee98081b1c3fe9656bb2b119c95d334ada4`. Independent MIT Rust in
`src/node115-entropy-provider/examples/poll_record.rs`.

## Evidence

Change types: non-ui

Test results: From the root run the commands below. The verifier logs exact
Cargo commands, compiler and analysis versions. Eight existing integration
tests passed per profile. All three new record traces matched per profile.
The scalar control diverged on two retries. The corrupt displacement changed
the second poll and close as predicted.

Proof of change: The original 61-row replay leaves poll memory untouched.
Its scalar interface cannot express writeback directly. The new scripted
Os implementation keeps the mutable record until close and drives the real
library fill, including open_device and its errno handling. The same example
also discards writes before each retry to reproduce the scalar limitation.
An attempted library edit failed make verify because the prior Rust packet
pins the crate README and lib.rs. Both were restored. The adapter lives
only in the example and preserves that historical replay.

Runtime logs: [offline.log](offline.log) contains disassembly, target hook
events, mutation output and compact Rust results. TRACE fields are terminal
return, successive fd/events/revents triples (unsigned revents bits), closed
fd, status and cached fd. Cargo timing may vary.

```sh
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/f12target"
p=research/work-items/RE-001-node115-part-foundation-12-proof
c=src/node115-entropy-provider
make doctor
make verify
python3 -B "$p/verify.py"
cargo +1.95.0 fmt --manifest-path "$c/Cargo.toml" --check
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path "$c/Cargo.toml" -- -D warnings
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations

The verifier uses the existing entropy-provider-emulation Rig and x86_115
interpreter with a replacement poll hook. It authenticates the ELF, parses
.eh_frame and checks the provider partition (748 bytes, 202 instructions).
In the 0x5bb9850..0x5bb99ad caller, the indirect call at 0x5bb987c uses
0x64e22f8 with RELATIVE addend 0x17718f0. The provider ends at 0x1771bdc
exclusive. The following 133-byte FDE is separate. No seed was needed.

At 0x1771ad9 and 0x1771add EAX is stored twice. The dword store at
0x1771ae1 initializes the two halfwords to 1 and 0. Both 0x1771af8 and
0x1771b97 use poll via 0x64e2320 with rsp+16, count 1 and timeout -1.
After errno 4 then 11 the retry path via 0x1771b8a reuses r15.
The first synthetic write changes only revents to 0x8000. The second
overwrites all fields to distinguish aliasing. Both close paths reload
rsp+12, preserving fd 7 despite fd -3 in memory. Zero and one both
lead to caching 19. A negative return with errno 12 leaves UNINIT.
The empty request isolates initialization from read.

Changing only the retry LEA displacement at 0x1771b80 from 0x10 to 0x0c
in the interpreter overlay aliases the saved fd. The second input becomes
7,7,0 and close sees -3 even though status and cache still match.

## Interpretation and limits

Record lifetime is inferred from those addresses and observed writes.
The writes are synthetic probes, including deliberately changing input
fields. No claim about kernel behavior, actual entropy, ABI identity,
concurrency or compiler output. No captured code was run. The existing
target_vectors and reseed_composition tests exercise the scalar path and
adapter. The locked path dependency chain remains rng-buffer-selection
then rng-refill. No new registerable byte window or gate.
