# RE-009 #3923 ABCI checkpoint root container entry

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base d449a7bfb9ef97b0fa94157b99dcfc77c3869234. Independent MIT Rust in
src/node115-abci/src/state/restore.rs and tests/state_restore_verify.rs.

## Evidence

Change types: non-ui

Proof of change: Base read_prefix returned Map(0) or Array(0) at unchanged
depth for 802a or 902a. New read_root_prefix consumes the header, leaves
2a unread and changes 32 to 31. Map returns missing field exchange,
array returns invalid length zero. Depth one instead returns tag 8 at
depth zero for either. The reader also routes strings and binary bodies
through the prior rejection implementations.

Runtime logs: offline.log records ELF VAs, FDEs, raw instructions, slots
and format data. From the 0x422e6aa call to 0x3266520, RE-016 statically
interprets through return or a boundary. 0x3266675 and 0x3266e3a check
u16 depth before subtraction, then branch on zero to 0x32672cd.
Zero on entry reaches 0x1681e40 via 0x64df848. Compare panic dispatch
only, without matching text or unwind. At 0x32672e3 the missing-field
argument identifies eight bytes at 0x458fc8. 0x32674ac calls the same
length constructor as binary-rejection. Both error exits skip depth
restoration. Tag 6 allocation uses a checked sentinel triple at the
0x141e3a0 formatter boundary. Text modeled from template and argument
bytes. Local Rust allocation size and handle checked separately.

Rows show depth | hex input | target projection | Rust. Compare consumed
bytes, residual depth and error or container kind/count. Tag 8 ignores
inactive words (shown zero). For nonempty maps stop at 0x3266718 with
count at rsp+0x78. For nonempty arrays stop at 0x3266e6b with EBP count,
RSI decoder and EDX zero before 0x32caf70. Only depth 32 represents
the fresh loader. Other depths exercise boundaries.

Test results: From root using logged versions and ABCI lockfile

    P=research/work-items/RE-009-i3923-state-restore-height-verify
    for n in root-containers binary-rejection string-rejection; do
        python3 $P/$n/replay.py >work/$n-check
        cmp work/$n-check $P/$n/offline.log
    done
    cd src/node115-abci
    cargo +1.95.0 test --offline --locked
    cargo +1.95.0 test --offline --locked --release --test state_restore_verify

260/260 at each optimization level. Five bit flips altered 104, 104,
52, 78 and 78 observations. Binary and string logs reproduced unchanged.
128 debug tests passed, one ignored. Release restore passed 24.
No captured execution, byte comparison, masks, registration or gate.
Scalar rejection, decoding Exchange and successful restoration remain
open. Next trace map key dispatch and key EOF from 0x3266718.
