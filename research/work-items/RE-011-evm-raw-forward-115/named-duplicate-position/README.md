# RE-011 #3922 Position of duplicate named transaction bytes

Component evm-rpc, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5e6766c25b207bbfb8d27b9d1a2d032a04087fc6. Independent MIT Rust in
src/evm-rpc/src/handlers.rs and tests/forward_params.rs. Unchanged lock.

## Evidence

See offline.log for linked ELF VA spans, FDE sizes and hashes, bytes,
relative slots and literals. At 0x1707a67 the string reader slot resolves
to 0x5c56b60. Both quote exits advance past the quote (0x5c56cac,
0x5c56ced). The five-byte comparison branches to a slot test at
0x1707aae. First occurrence consumes the colon and calls 0x1702c60.
Null first word exits at 0x1707b30 before another key is read.
Success stores the slot at 0x1707b62 and loops. A second hit branches
to 0x1707f23 and uses format 0x43351a before decoding its value.

Cleanup affects the diagnostic. The call at 0x1707de7 enters 0x1700a10.
The mask at 0x1700a2b skips HT LF CR SP, updating the cursor at 0x1700a47.
Colon takes the error at 0x1700aa1. The peek in 0x16ffc80 increments
a register only. 0x1707e42 retains the original error in r15, disposing
of the secondary error via 0x1707e82. Thus 0x1707fbc positions the duplicate
at the byte count immediately before the colon. The sibling named-missing-position
packet traces the shared position, wrapper and response path. The Rust parser
records the first duplicate prefix per params object, including whitespace,
and uses it only if the first value decodes. The batch test checks that
nested duplicates do not consume the next queued reply.

## Replay and limits

From the repository root on Linux x86-64. Exact tool versions and build
options in offline.log. Only the rebuilt offline server runs. To reproduce
before.json use --before on the base with this packet and retain the cases row.

    p=research/work-items/RE-011-evm-raw-forward-115
    r=$p/named-duplicate-position
    python3 -B $r/check.py >/tmp/duplicate.log
    cmp /tmp/duplicate.log $r/offline.log
    for x in $p/{named-missing-position,missing-forward-argument,forward-arguments} research/work-items/RE-016-node115-raw-response-translation/response-method-envelope; do python3 -B $x/check.py; done
    for m in evm-rpc node115-raw-response-translation; do for opt in '' --release; do cargo test --offline --locked $opt --manifest-path src/$m/Cargo.toml; done; done

435 mismatches before and zero after on 432 valid JSON objects and three
batches. Template corruption changes all results. Omitting cleanup changes
360 single cases and two batches. regressions.log contains selected test
output and digests, 29 and 28 tests per profile and 3059 prior comparisons.
make verify passed. catalogue-check reported stale shared README.md on the
base. No registry changes, compiled matching, masks, runtime or gate requested.
Assumes decoded keys, successful skips and unchanged raw params input.
Next trace diagnostics from 0x1702c60 on invalid first values.
