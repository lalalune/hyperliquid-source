# RE-012 #3911 · transport · frame read deadline overflow

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker part-transport-17, source base `98827506961288d8db81c904c03a5038cb9adc07`.
Independent MIT Rust in `src/node115-tcp-frame-plan/deadline.rs`.
The crate's lib.rs header decode, admission and interval functions and
tests/adversarial.rs cover framing without dependencies. The standalone module
and tests/deadline.rs extend the interval policy to deadline construction.
RE-012-tcp-frame-plan-115 excluded timers. RE-012-node115-frame-read
already identified the two nominal delays. This comparison follows both
overflow branches through the alternate clock sample and second overflow.

The initial lib.rs export failed make verify because the frame-plan and
listener-limit-binding manifests pin that file. The export was reverted.
The Cargo integration test and probe import deadline.rs by path alongside
the unchanged library. Public integration remains open.

## Static observations and interpretation

All addresses are ELF VAs. offline.log contains selected original bytes,
disassembly, relocation rows and hashes of four complete FDE ranges.
verify.py checks their actual PC-relative unwind records and CIE encodings,
full linear decoding and direct branch destinations. Indirect dispatch
and exception reachability are outside this check.

* Reader 0x2b78941 tests owner byte +8 for zero before header timing.
  The other arm loads 40.0 at 0x2b78994. The non-complete chunk path
  past 0x2b799f0 loads 20.0 at 0x2b79a91 and jumps to 0x2b79416.
  The xmm0 values spill at +0x150 and +0x168 and reload before calls
  0x2b78b1f and 0x2b79549 via 0x64e0f70 to 0x15ed960.
  For these positive integral doubles, biased exponents 1028 and 1027
  take 0x15edae7. Shifting the restored significand right by 47 or 48
  yields 40 or 20. The left-shifted low 52 bits are zero, so the
  billion multiplier and rounding contribute zero nanoseconds.
* The deadline samples at 0x2b78b37 and 0x2b79561 follow conversion.
  Earlier measurement calls are excluded. Clock ID 1 reaches
  clock_gettime via 0x5c842ed. The successful arm requires unsigned
  nanos below a billion. Thus no carry occurs here. SETO XOR SETS
  reduces to signed overflow for these positive delays. JNE at
  0x2b78b4d and 0x2b79577 leads to calls 0x2b78d2d and 0x2b79615
  through 0x64e1438. Ordinary stores are at destination +0x60/+0x68
  relative to rsp+0x120 or rsp+0x210.
* The alternate helper 0x5cf1ee0 calls the clock again at 0x5cf1ef0,
  adds 0x38640900 seconds and stores the new pair at the same offsets.
  JO targets 0x5cf1f6e with the 40-byte instant overflow diagnostic.
  We infer a panic and expose DeadlineOverflow. With a nondecreasing
  clock a first overflow necessarily implies a second. Regressing
  synthetic samples isolate fallback success and nanosecond provenance.

## Replay from repository root

```sh
P=research/work-items/RE-012-node115-part-transport-17-proof
S=src/node115-tcp-frame-plan
mkdir -p work
CARGO_TARGET_DIR=$PWD/work/target17 cargo +1.95.0 test -j2 --locked --offline --manifest-path $S/Cargo.toml
python3 $P/verify.py >work/replay17
diff -u $P/offline.log work/replay17
(cd $P && sha256sum -c MANIFEST.sha256)
```

cargo.log records 8 passing tests including a one-byte tail.
The verifier builds the real no_std library and probe with rustc 1.95.0
edition 2021 at opt-level 0 and 3, default linker, no external crates.
Each matches 57/57 oracle rows including sample counts, signed endpoints,
fallback equality and overflow. The oracle uses extracted delays and
unbounded Python sums. A one-bit mutation of the actual ADD immediate
is rejected after decoding a private copy independently of ELF hashing.
Tool versions and result hashes are in offline.log.

Static inference only. No captured execution, native timer registration,
clock failure, runtime-disabled path, unwind, ABI or compiler byte match
is claimed. No normalization, registerable window or gate requested.
Next question is how pending reader resumes retain the constructed timer.
