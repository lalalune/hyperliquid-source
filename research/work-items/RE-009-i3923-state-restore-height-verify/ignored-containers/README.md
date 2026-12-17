# RE-009 #3923 ABCI nested ignored checkpoint map and array values

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 1043c3f04c5f6a65f8073b0904df279fcd35b08f. Independent MIT Rust
in src/node115-abci/src/state/restore.rs and tests/state_restore_verify.rs.

## Evidence

Change types: non-ui

Proof of change: Previously seek_exchange stopped at 92 after three bytes
of 81a17892808101cd21. Now it consumes nine, restores the empty map's
charge and propagates the truncated integer descriptor 0x63f8470 at
depth 29 (32 minus root, array and open map). Removed the obsolete
DeferredIgnoredValue dispatch. No other src user found.

Runtime logs: offline.log includes ELF VA disassembly and FDE ranges,
relative tables and depth | bytes | target | Rust observations. At
0x32667d7 the root visitor calls 0x31d5e50. The map loop at 0x31d5f80
calls itself on key and value via 0x31d5f8b and 0x31d5fa7, with one
decrement per pair. Array loop calls once at 0x31d600b. Only tag 9
continues. Non-success branches 0x31d603f and 0x31d62c3 bypass the
0x31d6031 depth increment. Empty containers still charge first.

Rust uses a stack of remaining sibling counts and a widened 2*n for
map children. Storage grows with open depth, independent of declared
counts. The df80000000 case would erroneously finish with u32 doubling.
This models cursor and depth effects, excluding native stack layout.

Test results: From repository root with logged toolchain and crate lock

    P=research/work-items/RE-009-i3923-state-restore-height-verify
    for n in ignored-containers ignored-extension seek-exchange; do
        python3 $P/$n/replay.py >work/$n-check
        cmp work/$n-check $P/$n/offline.log
    done
    cd src/node115-abci
    cargo +1.95.0 test --offline --locked
    cargo +1.95.0 test --offline --locked --release --test state_restore_verify

142 debug passed, one ignored. Release restore 27 passed. As in sibling
ignored-extension use the seek-exchange probe and static RE-016 machine,
checked missing-field formatter stub and stops before Exchange. Compared
cursor, depth and active diagnostic fields or dispatch at opt 0 and 3.
2036/2036 each plus both prior logs reproduced. Marker, extension body
and depth error bit flips changed 92, 19 and 998 rows respectively.
Fixmap count mask flip changed 189/1664 single-pair root cases. With
two pairs that mutation can redirect leftover bytes to a different
root-key diagnostic and fail the formatter stub assertion. Excluded
those rows only for this mutation. An exploratory 0x31d6298 flip had
no differences and is uncredited.

No node execution, compiled comparison, normalization, registration or
gate. Cached markers, unsupported root keys, Exchange materialization
and duplicates remain open. Next trace numeric root keys to their
diagnostic or field dispatch at the 0x3266718 loop.
