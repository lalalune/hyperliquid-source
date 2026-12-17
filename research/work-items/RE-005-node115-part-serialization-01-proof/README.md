# RE-005 #3907 Gossip response unexpected-variant context

Serialization, Linux AMD64 #115, ELF SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 58f0dc0c180a13aa7c26e256ddbf88e29e83e997 with the MIT lib.rs
addition identified by raw.txt. No captured execution.

## Evidence

Change types: non-ui

Proof of change: The base exposed offending values via three Rust errors.
Error::unexpected_variant now also reports the exact diagnostic type and
inclusive bounds for each. The original text probe flattens errors and
cannot check this context. Packet probe.rs links the actual envelope rlib
with the locked local response-record and transitive u64-reader-state
packages. Existing tests and the text probe remain unchanged.

Observed ELF VAs in raw.txt come from the two actual PC-relative FDEs
at 0xfc60bc and 0xfc5f8c. The verifier checks their CIE encoding, decodes
both full spans, and checks local direct branch destinations. The unrelated
indirect dispatch at 0x5aaca27 is outside the selected paths.

* After the u32 call at 0x5aac7d5 and exclusion of tags 0 and 1,
  0x5aac7fe branches on inequality with 2. The invalid path stores kind
  5 at +8 and the full eax at +12. Its 17-byte name at 0x93c571 and
  descriptor at 0x456bb0 differ from both marker paths.
* Outer invalid bytes branch to 0x5aaca7f with length 52 and descriptor
  0x451270. The name at 0x917481 identifies Option of GossipStatus.
* For outer 1, the call at 0x5aac886 reaches 0x5aabd20. After four
  scalar reads, 0x5aabe25 branches to 0x5aabf14 with length 50 and the
  same descriptor. The label at 0x9173df identifies Option of Round.
  The child stores kind at +8, zero-extended byte at +12, pointer at
  +16, length at +24 and descriptor at +32. Child word 2 routes through
  0x5aac8b7 to the parent error stores, which preserve those fields and
  finish with word 5. Outer absence bypasses that comparison.

Inference: The trailing u32 pair in each 16-byte descriptor represents
inclusive bounds, consistent with the actual accepted branches. The API
projects active fields only. No padding, enum ABI, formatted message,
field units or compiler identity claimed. The record packet already
identified the Round name. The new comparison checks propagation through
the parent and distinguishes all three contexts.

Test results: 529/529 per profile, comprising 508 corrupt option markers,
12 invalid tag encodings through u32::MAX and nine controls for successful
reads, truncation, invalid width and charge refusal. Static expectations
use ELF strings and bounds plus branch arithmetic and prior envelope
charge semantics. No normalization. See raw.txt for samples and complete
output hashes and regression.txt for four tests and the legacy comparison
(47,292 cases per profile, six detected mutations).

## Replay from repository root

Use a fresh regression output path. The verifier builds only local code.

```sh
p=research/work-items/RE-005-node115-part-serialization-01-proof
s=src/node115-gossip-response-v2-envelope
python3 "$p/verify.py" >work/part01-replay.txt
cmp "$p/raw.txt" work/part01-replay.txt
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$s/Cargo.toml" --target-dir work/part01
CARGO_BUILD_JOBS=2 python3 -B research/work-items/RE-005-gossip-response-v2-envelope-115/qualify.py work/part01/recheck
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

No registered byte windows or gate changes. Next trace the consumer of
the descriptor to verify formatting and the meaning of its first word.

## Preserved input for earlier replays

The original [src/node115-gossip-response-v2-envelope/src/lib.rs](lib.rs-before.txt) is preserved byte for byte for the
1 prior packet manifests that pinned it. Their SHA-256 values are unchanged.
The integration check uses this snapshot for the older comparisons and
the current Rust source for the new tests.
