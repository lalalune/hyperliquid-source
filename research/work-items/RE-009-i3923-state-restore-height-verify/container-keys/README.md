# RE-009 #3923 ABCI rejection of container and reserved checkpoint keys

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 6ba5a8f4fcd2a2bc3b7e8322bd47fcdc7996bb8b. Independent MIT Rust
in src/node115-abci/src/state/restore.rs and tests/state_restore_verify.rs.

## Evidence

Change types: non-ui

Proof of change: seek_exchange previously deferred at offset 1 for
8181c10021. It now consumes the map header and retains c10021. Initial
depth 32 becomes 30 with an owned map error. Depth 2 becomes 0 with
tag 8 before formatting. Reserved c1 as a key returns 0xc102 directly.
The store-free read_root_key still defers container diagnostics to its
caller.

Runtime logs: offline.log includes FDEs, ELF VA instructions and tables,
depth | input | target | Rust. Interpret statically from 0x3266520
(caller 0x422e6aa) with the RE-016 machine. Key loop 0x3266718 reaches
0x326684a or 0x3266c65 after length reads. Calls at 0x3266881 and
0x3266c98 select unexpected kinds 11 and 10. Both errors propagate via
0x3267529 without restoring depth. Reserved branch 0x326771a bypasses
the visitors. Check the template, display callbacks and vtable at the
0x141e3a0 format boundary. Reconstruct text using the logged ELF data
and supply a synthetic allocation. Compare active diagnostic fields,
cursor and depth only. No node execution or allocator equivalence.

Test results: From repository root using logged tools and crate lock

    P=research/work-items/RE-009-i3923-state-restore-height-verify
    for n in container-keys unsigned-keys; do
        python3 $P/$n/replay.py >work/$n.log
        cmp work/$n.log $P/$n/offline.log
    done
    cd src/node115-abci
    cargo +1.95.0 test --offline --locked
    cargo +1.95.0 test --offline --locked --release --test state_restore_verify

144 debug passed, one ignored. Release restore 28 passed. 976/976 at
both levels plus prior unsigned log reproduced. Covers all fixmap and
fixarray counts, wide lengths including truncated and maximum values,
four depths and a preceding ignored pair. Visitor kind and reserved
marker bit flips changed 318, 318 and 16 rows. No compiled comparison,
normalization, registration or gate. Exchange materialization and cached
markers remain open. Next resolve signed field identifiers through the
0x33e4c40 helper and its signed integer format arguments.
