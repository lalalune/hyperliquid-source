# RE-012 #3927 · Queue greeting to timed frame

Node-runtime, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Initial base 93e8fb4afb3af02633ad343e15dbb3178ad84fc6, retested on
6de19cb6ed83e6c2c511b18995ee6d91044a22c2. Change types: non-ui.

## Evidence

Proof of change: [greeting-send](../greeting-send/README.md) stopped
at sender inputs. Its 60.0 is the supplied argument only. The new
Greeting::sender in src/node115-peer-queue connects to the existing MIT
[frame sender](../../RE-012-node115-owned-frame-send/README.md) through
a local Cargo path. This implementation dependency follows the actual
0x2b684b5 call. Original package boundaries remain unknown.

Runtime logs: offline.log includes tool versions, FDE hashes, ELF VA
disassembly (file offset VA minus 4096), relocations and probe hashes.
Length three clears DL at 0x2b7a2e5 regardless of the port. SIL then
clears and the uncompressed branch sets R15D to zero. The allocation
is eight bytes. BSWAP and the dword store give 00 00 00 03. The marker
at +4 is zero and memcpy at 0x2b7a79e copies all three bytes to +5.
One chunk fits below 4000000. The zero word at caller+0x220 goes
through RCX to sender+0x58. Its low byte selects the literal at
0x459b70 (offset equals VA), overriding the adjacent 60.0. The
[prior conversion](../../RE-012-greeting-deadline-115/README.md)
establishes 20 seconds plus zero nanoseconds. This timer uses a fresh
sample at 0x2b7ac8c. The queue retains its separate 5 or 60 second limit.

Test results: 32 tests per profile including expiry after suspension.
Each profile checks 65536 byte pairs with a blocked write at offsets
0 through 7 cyclically. Every resume preserves one arm, an eight-byte
charge and exact wire bytes. Nonboolean flags test encoding only.
25 instruction mutations rejected. The replay diff preserves older
results, including the 235 vs 248 mismatch, and tracks updated hashes.
Only digests and encoder symbol metadata may differ. The compiler
section itself stayed identical. No normalization or new placement.

## Reproduce at this revision

From root with the two initial-link build directories prepared per
[initial-link](../initial-link/README.md), use the locked offline builds.

~~~sh
p=research/work-items/RE-012-node115-peer-response-queue
q=$p/greeting-frame
python3 -B "$q/check.py" | sed 's/ *$//' | diff - "$q/offline.log"
bash "$q/replay.sh" | diff - "$q/replay.diff"
bash "$p/draw/test.sh" | diff - "$q/test.log"
cargo clippy --manifest-path src/node115-peer-queue/Cargo.toml --offline --locked --all-targets -- -D warnings
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Static only. No network or captured execution. Synthetic Write and timer
callbacks exclude host I/O, actual driver scheduling and remote receipt.
The length guard is a Rust adapter restriction. No gate. Next determine
when suspended states consult the outer deadline and release a stream.
