# RE-001 node #115 foundation-p07 | block_events recorder pair hash (0x4e4bc20)

Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static only; the captured binary is never executed.
Issue #3906 (foundation part p07, taken from the foundation-lead list). Component: assets (owner of the callers).

## Result

One window, 0x4e4bc20..0x4e4bda5 (389 B), compares relocation-qualified with a rustc 1.95.0 compiler object:
383 bytes raw-equal, the 6 other bytes are the two rel32 fields of the calls to Hasher::write, and both resolve
to 0x4ecead0 with relmatch outcome "equal" (windows.json, relocation_destinations). 0x4ecead0 itself
(core sip::Hasher::write, 471 B) is already registered by another packet and is not credited here; the harness's
write body is also byte-equal to it.

## Observations (evidence.py, offline.log)

- 0x4e4bc20 starts a complete .text FDE of 389 bytes.
- Its only direct callers are 0x545f6c8 in 0x545eaf0 and 0x54605b0 in 0x545fa30. Those two are called only from
  0x51fa7a0 and 0x51f9c70, registered as block_events::recorders::Recorders::record_spot and ::record (assets).
- The body stores the SipHash initial state immediates "somepseudorandomlygeneratedbytes" with zero keys, zeroed
  tail/length fields, calls Hasher::write twice with an 8-byte buffer holding the first and then the second u64
  argument, and inlines the SipHash-1-3 finish (xor 0xff, three d-rounds).

## Inference

The source is `let mut h = DefaultHasher::new(); a.hash(&mut h); b.hash(&mut h); h.finish()` for two u64 values
(harness/l1/src/main.rs, hash_pair). The meaning of the two values in the recorders is not known; the label
names only the hashing. Hashing a (u64, u64) tuple gives the same calls, so the exact argument type is unknown.

## Build device

`hash_bytes` (a Hasher::write user with a run-time length) is a harness device, not a claim about the node. Without it
LLVM specialises write for the constant length and drops the length argument (379 B), and with only constant
lengths 4 and 8 it narrows one compare inside write (cmp r8,4 instead of cmp r11,4). #115 passes edx=8 and has the
general write body, so write has run-time-length callers in the node.

## Reproduce

    bash research/work-items/RE-001-node115-foundation-p07-recorder-hash/build.sh $TMPDIR/rh
    python3 research/work-items/RE-001-node115-foundation-p07-recorder-hash/pack.py $TMPDIR/rh
    python3 tools/run_tests.py --only tests/test_foundation_p07_recorder_hash_115.py

pack.py writes bodies.bin, bodies.json, windows.json, the shard research/byte-windows/assets-p07-recorder-hash.json
and the evidence pins in research/byte-windows.json. Tools in tools/ are copied from
RE-001-node115-foundation-p07-token-resolver.
