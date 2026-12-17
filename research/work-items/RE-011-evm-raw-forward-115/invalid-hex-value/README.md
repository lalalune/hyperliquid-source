# RE-011 #3922 Raw transaction hex errors

Component evm-rpc, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 579457b45ec167b5366de532c10333bbddc21975. Independent MIT Rust in
src/evm-rpc/src/handlers.rs and tests/forward_params.rs, same lock.

## Observations and inference

offline.log binds ELF VAs to FDE extents, body digests, instruction bytes,
relative slots and formats. The positional parser advances the slice by one
at 0x173f5b8 before zeroing the cursor. Its wrapper returns a present error
at 0x16fd191, branching via 0x173f647 to 0x173f75c. Named arguments use
the object base (see named-duplicate-position). Both call 0x1702c60.
The quote paths at 0x5c56cac and 0x5c56ced consume the closing quote.

0x16ef329 calls 0x167afd0. Both odd length and invalid digits return
the signed minimum first word, taking JO after negation. See parent
hex-cases.tsv for input classification. 0x16ef3e8 retains the full decoded
slice and selects tag 5. 0x5c54c30 formats invalid value with expected
text from 0x640b6b0 through vtable slot 0x640b6d8. Table 0x945134
dispatches tag 5 to string format 0x43e4a7 and Rust str Debug at
0x1689750 (existing RE-002-node115-thin-sysroot-neighbor-link comparison).
Null result at 0x1703276 leads to 0x17031f2 fixing the position before
outer cleanup. Infer raw byte columns with escaped input decoded for display.
Rust preserves the first argument prefix as a borrowed slice per request.

## Replay and limits

From repo root on Linux x86-64. Tool versions and build flags in offline.log.
Only the rebuilt offline server executes. To reproduce before.json use
--before on the base with this packet present and retain the final row.

    r=research/work-items/RE-011-evm-raw-forward-115/invalid-hex-value
    python3 -B $r/check.py >/tmp/hex.log
    cmp /tmp/hex.log $r/offline.log

regressions.log lists commands and selected outputs. 290 mismatches before,
zero after across 288 single requests and two batches. Template corruption
detected throughout. Counting the bracket changes 72 singles. The projection
uses JSON quoting for the selected Rust Debug-compatible characters.
Out of scope: arbitrary Unicode escaping, malformed JSON, full helper or
relocation closure, compiled matching, runtime and gate credit. Next trace
integer range errors inside byte arrays.
