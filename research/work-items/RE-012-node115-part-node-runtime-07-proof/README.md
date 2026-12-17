# RE-012 #3927 · Queue connection timer overflow

Linux AMD64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Worker part-node-runtime-07. Base 7b56eb22394aebca03c9651c4c6216119fa96d0e plus this packet and
src/node115-peer-queue/connect.rs. Independent MIT Rust.

## Evidence

Change types: non-ui

Proof of change: [Connection deadline](../RE-012-node115-peer-response-queue/connect-deadline/README.md)
stopped at None. Attempt::first_poll_with_clock now follows the alternate
edge into the [shared timer helper](../RE-012-node115-owned-frame-send/deadline-overflow/README.md)
and returns a FirstPoll on successful construction. The one-sample API still
exposes the checked sum. The sender dependency uses unsigned Duration for
clock samples, so the queue keeps its signed seconds and normalized nanos.
No changes to sender, response-set decoding, selection, draw, registration,
cancellation or the later send and receive timers.

Observed in the digest-checked ELF using readelf FDEs and Capstone:
0x2cc5265 calls 0x2b14520. For the integral 5/60 second delays from
the prior conversion proof, the sign bit is clear and nanos cannot carry.
Signed overflow routes 0x2b1455c to 0x2b1457e. The call through
0x64e1438 resolves by RELATIVE to 0x5cf1ee0 with destination rsp+0x18.
It calls the same clock function with ID 1, adds 0x38640900 to the new
seconds and branches on overflow to the 40-byte diagnostic. On normal
context acquisition it stores seconds and nanos at +0x60 and +0x68.
The builder rejoins at 0x2b145e3 and copies rsp+0x78 to output+0x60.

Inference and limits: the diagnostic path is modeled as a Rust panic.
The caller's earlier timing sample is outside this API. Decreasing scripted
samples isolate the successful fallback, which a nondecreasing clock already
near signed maximum cannot reach. No clock failure, disabled timer context,
unwind equivalence, captured execution, external services or gate claims.

Runtime logs: offline.log contains tests, focused disassembly, FDE hashes,
and the differential. Across all 256 mode bytes, 1536 ordinary results,
1024 synthetic recovery results and 512 panics agree, including call counts.
Changing bit zero of the decoded immediate in a private instruction copy
causes 1024 disagreements. The model uses the prior flag and conversion
mapping and extracts both doubles and the fallback delta from #115.

Test results: 35 debug and 35 release tests passed. Replay from repository root
with Python 3, pyelftools, Capstone, binutils and Rust 1.95.0.

```sh
p=research/work-items/RE-012-node115-part-node-runtime-07-proof
bash "$p/run.sh" >work/replay07.log
diff -u "$p/offline.log" work/replay07.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR=work/p07 cargo +1.95.0 clippy --offline --locked -j2 --manifest-path src/node115-peer-queue/Cargo.toml --all-targets -- -D warnings -A clippy::needless_return
```

Strict Clippy without the allowance failed on unchanged cancel.rs:55.
make doctor and make verify passed on c162a4ab1ecaa092dd566348d236dfde4fc0c585
before packet finalization. Full suite deferred to integration.

## Coordinator notes

No new compiler window. Exploratory release compilation of the greeting
append reproduced 235 vs 248 bytes at 0x2cd8270. Adding variable u64 and
byte slice extensions in the same code generation unit yielded 257 bytes,
still unmatched. 0x2b7a290 appears in catalogue extent mismatches.
The existing [selection proof](../RE-012-node115-peer-response-queue/selection/README.md)
proposes 774 bytes at 0x5acbae0. Review that candidate separately.
