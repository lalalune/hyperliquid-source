# RE-005 #3917 quorum voter bulk insertion data closure

Bridge allocation, rust-alloc dependency on Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision d62dc1ccd5a09dc39e2bdc6e09f2fc7a7e5e9b6f.

## Reproduce

From project root, run the sibling quorum-voter-collection build and
comparison commands first. This reuses both rustc 1.95.0 ThinLTO builds
from that packet, including its locked offline allocator. Then run

~~~sh
q=research/work-items/RE-005-node115-bridge-request-mutation/quorum-voter-bulk-placement
python3 -B "$q/replay.py" work/voters3917/x work/voters3917/y
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: existing node115-rsc-354faf0 in
  RE-002-node115-sysroot-imports-link/linked-code.bin at offset 531845
  reproduces 2187/2215 target bytes. Applying only GOT and unwind
  relocations to this new build reproduces those historical bytes exactly.
  The seven remaining PC32 fields at +7fe, +805, +819, +820, +844,
  +853 and +85a account for all 28 differing bytes (hex offsets).
- Runtime logs: offline.log includes target SHA, tools, ELF VA FDEs,
  dynamic records, data bytes, caller symbol, both builds and controls.
- Test results: 2115/2215 raw compiler bytes, 2215/2215 placed with
  25 relocation records and no masks. Both builds agree. One mutation
  per code byte and one per PC32 data object rejected in each build.

## Implementation and comparison

Collector 0x451d640 calls 0x354faf0..0x3550397 at 0x451d71f. Its PLT32
symbol matches the Rust bulk_push specialization in both builds. Replay
adapts finished-bulk-placement and checks the caller's placed bytes and
source digest (sorted JSON input hashes including voters.rs). A first
check omitted the test source from the digest and correctly failed.
Each compiler message or location section must independently equal
the target bytes. Four 24-byte locations also resolve their path pointer
to 0x4344f8 via RELATIVE entries. The compiler path, length and source
coordinates match alloc's btree/node.rs. These are static checks only.

## Results and limitations

Controller candidate bodies.json bodies[0].placed_hex offset 0 replaces
the comparison for node115-rsc-354faf0. Count the extent once and retain
the prior negative. No claim about source type uniqueness, allocator
internals, exception tables, whole-node identity or a gate. Next recover
the 784-byte inner Vec collector at 0x3dd9f10.
