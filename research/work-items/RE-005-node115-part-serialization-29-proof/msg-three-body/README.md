# RE-005 #3907 · What does Msg tag 3 read after the tail?

Serialization fork, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1da49910f376ed4080d902d2334608f2dec6e540.

## Reproduce

Run at repository root with the tool versions in offline.txt

    q=research/work-items/RE-005-node115-part-serialization-29-proof/msg-three-body
    bash "$q/run.sh"
    (cd "$q" && sha256sum -c MANIFEST.sha256)

Only local Rust runs. The checker imports the sibling msg-dispatch replay.
Source hashes in the log are snapshots. Checkout paths were removed.

## Evidence

Change types: non-ui

Proof of change: src/node115-bincode-container-codec/src/lib.rs lacked
the body called at ELF VA 0x2b6b394. decode_msg_three_body now consumes
the inner address, five individually charged compact words and a fixed
32-byte field. The split after two words corresponds to the separate
error blocks at 0x2e417c8 and 0x2e417fd. Domain names remain unknown.

Runtime logs: offline.txt records both disassemblies and GOT relocations.
Throughout FDE [0x2e41660,0x2e41890) calls to 0x2cd7d20 and 0x2cd7ac0
require success byte 18. The array reader 0x2cd7ca0 instead returns
error byte 1. The checker follows individual bytes from assumed helper
results to stores. Error writes one then 32 error bytes at +8. Success
writes zero, array at +8, words at +40 and address at +80. Four trailing
padding bytes are outside these stores. See parent-prefix for reader evidence.

## Results and limitations

Test results: two optimized reports agree. All 135 target and 117 object
instructions visited across seven failures and success, including 40 or
100 output bytes per path respectively. All 15 target mutations rejected.
51 tests passed per profile, including tests/msg_three_body.rs with 57
cuts, limit checks, 70 short widened payloads and a noncanonical success.

The 560 versus 463 byte extent mismatch precludes aligned comparison.
No masks, linked helper identity, padding semantics, unwind equivalence,
registration or gate claimed. The catalogue already lists a separate
grouped implementation at this VA. Next connect this reader to MsgStep
and check the caller through return.
