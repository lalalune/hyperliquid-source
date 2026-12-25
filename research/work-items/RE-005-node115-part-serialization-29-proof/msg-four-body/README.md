# RE-005 #3907 · What follows the Msg tag 4 tail?

Serialization fork, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base eb9807c4b92888acf98014227595b2910bd44e0d.

## Reproduce

From the repository root with the versions in offline.txt run

    d=research/work-items/RE-005-node115-part-serialization-29-proof/msg-four-body
    bash "$d/run.sh"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Static ELF analysis and local Rust only. Two optimized object reports
agree. Source and lock hashes are snapshots. Checkout prefix removed.

## Evidence

Change types: non-ui

Proof of change: src/node115-bincode-container-codec/src/lib.rs now
composes the separate address, word and QC readers as decode_msg_four_body.
The fifth entry at ELF VA 0x604ba4 leads to 0x2b6b06d. After a successful
tail, 0x2b6b0cf calls FDE [0x2e41ae0,0x2e41ce1). Its five direct calls
read 20 bytes, three individually charged words and the bare QC in order.
See msg-dispatch, parent-prefix and optional-qc for helper attribution.
Names are inferred. The three words have no count or group precharge.

Runtime logs: offline.txt records bytes, call targets, object relocations,
branch checks and Rust results. The static trace assigns distinct labels
to each byte returned by each call and follows the copy instructions.
It checks the reader argument and symbols, compares 18 or 2^63+1, and
checks the full output write map through return. Failure writes the
sentinel and 32 bytes from the failing result. Success copies QC +0..103,
three words at +104,+112,+120 and the address at +128. Labels track
copies even for potentially uninitialized padding.

## Comparison and limits

Test results: 46/46 per profile. tests/msg_four_body.rs includes 61 cuts,
charge failures, widened forms, and 18 reserved markers. An initial
expectation of uniform U64 errors failed. With nine bytes left the fast
path reports U32 without consumption. With eight the slow path consumes
the marker and reports U64, consistent with parent-prefix.

Six normal paths cover 127/127 target and 109/109 source instructions.
All five call, five branch and one word placement mutations rejected.
One extent mismatch, 513 target vs 447 compiled bytes. No masks, aligned
byte credit, linked identity, unwind, complete helper equivalence or gate
claimed. Stack management is outside the copy model. The earlier error
helper mismatch remains. Next follow 0x2b6b0f0 to join the Msg return.
