# RE-001 #3906 Foundation utilities — what survives the projected row write?

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a9b8bf778d7728ff2b9dae6e297682a410db9993. The previous executable
adapter returned a vector of hits. The independent Rust line module now
builds the two collection forms for ordered set inputs, frames the line
and models rotation, write and extra flush on normal returns.

## Evidence

Change types: non-ui

Proof of change: [offline.log](offline.log) records ELF VAs, FDEs, bytes,
full disassembly of ten focused bodies, relocation addends and tool versions.
The only E8/E9 candidate for the consumer in .text is the producer call
0x5a71e10, decoded from the enclosing FDE. Computed references remain open.

* 0x4d55b50..0x4d55cb2 checks the length **after** compaction at
  0x4d55bcc. Through 64 it sets head zero and passes minimum zero to
  0x5806a40. Above 64 it supplies an owning iterator to 0x5168480
  and marks the result with the high-bit sentinel. VecDeque shrink and
  BTreeMap are logical models consistent with consumption and cleanup.
  Capacity and tree shape are outside this claim. Filtering ordered
  unique keys preserves order, avoiding any assumption about sort stability.
* 0x4e3dfb0..0x4e3e226 samples through 0x64e0990. The clock stores
  three words at 0x1629746..0x162974f. The caller copies these before
  the rows and also supplies a separate copy to rotation through
  0x64e0f80. The disabled sentinel at +0x48 is checked **after**
  rotation. Disabled skips opening, writing and the last-time update.
  Otherwise a returned path triggers open through 0x64e0020, replacement
  of 80 bytes and updates to +0x98, +0xa8, +0xa9. Period meanings follow
  the reads in 0x1546570 and the parallel RE-008-line-writer-consumer-115
  study. After 0x50e89d0 returns, the stamp is stored at +0x9c..+0xa8
  even on returned serialization failure. Extra flush checks +0xaa,
  0x64ffe50 and the current writer sentinel in order. The common exit
  releases the rows and returns the sampled time via the hidden output.
* 0x50e89d0..0x50e8cf3 allocates 128 bytes, writes an array with the time
  through 0x4fcd860 then the rows through 0x5057fe0, closes it, appends
  LF and calls 0x14c37f0. The returned serializer error branch at
  0x50e8b37 frees temporary storage and returns without this byte call.
  The ordinary form supplies two 32-byte-stride spans with tag 2.
  The tree form supplies root, height and count. Each pair passes
  width 42 and key length 20 to 0x4e1c250. Zero R8D at 0x4e1c25d
  preserves the leading nibble in 0x2eabb50. The prefix word is 0x7830
  and 0x455d40 holds lowercase digits. The value at +24 goes through
  0x56187a0, which writes null for either infinity and all NaNs.
  Projection sanitizes these first. The general serializer test supplies
  them directly.

## Reproduce

Test results: From repository root on Linux x86-64, Rust 1.95.0,
Python 3.12.3, Capstone 5.0.7 and GNU binutils 2.42

~~~sh
d=research/work-items/RE-008-node115-latency-ema-projection
s=src/node115-latency-ema-projection
for q in "$d"/collector-*/check.py; do
  python3 -B "$q" | diff - "${q%/*}/offline.log"
done
cargo test --locked --offline --manifest-path "$s/Cargo.toml" -- --test-threads=1
cargo fmt --manifest-path "$s/Cargo.toml" -- --check
cargo clippy --locked --offline --manifest-path "$s/Cargo.toml" --all-targets -- -D warnings
python3 -B "$d/verify.py" --self-test
python3 -B tests/test_node115_latency_ema_projection.py
~~~

Runtime logs: [tests.log](tests.log) records 20 passing tests including
64 state combinations, wrapped storage, negative zero, empty output,
20/21 and 64/65 hit boundaries. Six Python tests and five prior collector
replays passed. The 256-key Rust frame matches all 12,552 bytes assembled
from target punctuation, prefix and table with supplied tokens "T" and 1.
All 21 wrong displacements and 16 changed table entries rejected.

This is a static comparison with synthetic formatting callbacks. No
captured execution, real file effects, panic equivalence, exact finite
number or timestamp text, compiled window registration or gate claim.
Next compare the finite token formatter at slot 0x64e13d0 with the
existing decimal implementations before replacing that callback.
