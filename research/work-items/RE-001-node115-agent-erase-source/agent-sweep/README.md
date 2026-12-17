# RE-010 #3914 · l1-shared owner and expiry sweep

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9ab4c3e5bb4fe72afd85c761e412e5d9db5bfc3e. From repository root
run `bash research/work-items/RE-001-node115-agent-erase-source/agent-sweep/replay.sh`.
See offline.log for linked VAs, FDEs, relocation slots, tool versions,
input hashes, disassembly and results. Only reconstructed code executes.

## Observations and interpretation

Previously only explicit writes scheduled cleanup. At 0x2be3ecd
the pending pass precedes the optional sweep. 0x2be4066 builds the
collection at rsp+0x60 passed via RSI to slot 0x64e7908. The clock copy
at +0x3f0 goes in RCX. The nonce cutoff in RDX is independently derived
as documented in nonce-sweep. sweep_agents starts at this call boundary,
accepting the collection as a set of keys and the original exchange time.

* 0x3be8018 and 0x3be8064 traverse tracker +0 and +0x48. The wrappers
  call 0x3d97a90 and 0x3d97260 respectively. 0x4716520 returns one for
  a matching owner. On miss the primary and all extra addresses are
  collected. On hit the 64-byte primary row and 56-byte extra elements
  use zero as absent expiry, signed packed date and unsigned seconds
  and nanos. Equality survives. Both compact in order and 0x3da7d60
  returns false for an empty extra vector. The removed keys feed two
  sets. Rust unions them since the only membership consumer uses OR.
* 0x3d973d0 scans 48-byte reverse entries without removing them. The
  lookup at 0x3ee7048 confirms key +8. Owner +28 missing from RSI or
  key found in either set selects the pair at 0x3d975b0. 0x3900b00
  compares agent before owner. Iteration via 0x39052e0 drives owner
  lookup and insert on miss at +0x120. 0x3900d60 inserts the agent
  and date into the existing set. This differs from explicit erase's
  singleton replacement. The duration literal at 0x458e08, time slots
  and maximum fallback match the existing six-second calculation.
* The last pass calls nonce pruning. The caller can subsequently use
  consume_pending with the separate preservation set. The integration
  test exercises equality, midnight rollover, a preexisting pending
  entry, both clocks, nonce aging and actual removal at the deadline.

## Comparison and limits

The offline probe matched 1024 synthetic trackers across all eight
owner subsets, including inconsistent reverse rows. check.py interprets
the first primary and extra comparator branches at file offset VA
minus 4096 with synthetic loads. Set and map effects are inferred from
the traversal, with fixtures covering null, signed date and unsigned
time controls. Inclusive expiry changed 491 outputs, dropping the
reverse owner miss changed 672 and singleton replacement changed 999.
Historical tracker replays passed before refreshing live hashes.
No native allocation or hash layout, runtime, compiler identity,
normalization, relocation closure, registry entry or gate claimed.
Next determine the exact key selection in 0x2a8ccc0 and maintenance
condition before invoking this sweep.
