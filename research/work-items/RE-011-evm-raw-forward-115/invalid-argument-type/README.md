# RE-011 #3922 Wrong argument type in eth_sendRawTransaction

Component evm-rpc, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 10aa66a615edacedb78801a887d75ac31d444131. Independent Rust in
src/evm-rpc/src/handlers.rs and tests/forward_params.rs. No lock changes.

## Observations and interpretation

offline.log records linked ELF VAs, FDE extents, body hashes, selected
instructions, slots and data. Both argument forms reach 0x1702c60.
The 0x47e12c table dispatches booleans, null and map. Signed and unsigned
integer arms reuse 0x1700040 from invalid-byte-integer, setting tags 2
and 1 at 0x170323a and 0x170322e. Even 0 and 255 here are wrong types.
All three calls at 0x1703090, 0x17031e6 and 0x170325c use 0x5c54bd0
with vtable 0x640b620. Slot +24 resolves to 0x16f0fb0 with 84 bytes
at 0x45a698. The invalid-byte-type replay supplies the common renderer.

The map arm stores the cursor after the opening brace at 0x1703076.
0x17030e8 calls 0x1700a10. Mask 0x100002600 advances over whitespace.
0x1700a96 consumes a closing brace. A key instead takes 0x1700aa1
without advancing. The original map error is saved at 0x1703119.
Cleanup success and disposal of a secondary error converge at 0x1703270.
0x1703316 reloads that original error for position repair at 0x17031f2.
Infer a prefix ending before the first key or after an empty map. Rust
uses the first argument slice so later duplicates cannot move the cursor.

## Replay

Run from repository root with locked offline dependencies on Linux x86-64.
Only rebuilt Rust executes. Versions, flags and input/output digests are in
offline.log. For before.json use --before with this packet on the base
and keep the last row. regressions.log records tests and current digests.

    r=research/work-items/RE-011-evm-raw-forward-115/invalid-argument-type
    python3 -B $r/check.py >/tmp/argument.log
    cmp /tmp/argument.log $r/offline.log

288 singles and two batches, 290 mismatches before and zero after.
Counting whole nonempty maps shifts 96 singles. Corrupting the position
template changes all 290. Includes signed minimum and unsigned maximum,
UTF-8, CRLF, duplicate keys and positional trailing arguments.
No normalized or compiled comparison, full helper closure or gate request.
Next resolve float tag 3 formatting at 0x5c551d0, including negative zero.
Overflow and malformed JSON remain outside this projection.
