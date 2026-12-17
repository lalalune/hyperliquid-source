# RE-012 #3911 | Which epoll records resume a pending TCP frame?

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9a8994969ee4a4c2fb351a51d165b34b13b28942. Independent Rust in
src/node115-owned-frame-send/lib.rs and tests/epoll.rs. No lock changes.

## Reproduce

From repo root on Linux with rustc 1.95.0, GNU readelf, Python and
Capstone, run
`bash research/work-items/RE-012-node115-owned-frame-send/epoll-dispatch/run.sh`
then `make verify catalogue-check`. Only offline reconstruction executes.
Versions, hashes and profile output in tests.log and static.log. The run
script redirects earlier comparators to fresh outputs in memory.
before.log records cargo test --test epoll against base with new tests.
catalogue.log records successful packet verification and unrelated stale
shared README.md on this base. No shared file changed.

## Evidence

static.log has full 729-byte FDE disassembly (ELF VA, text offset VA
minus 4096). 0x5ceedfc resolves via 0x64eb060 to epoll_wait. For a
successful nonempty return, 0x5ceee34..48 scales index by twelve and
loads the token at +4. Zero skips, one sets +28, other tokens select
the readiness base. Flags at +0 yield RSI for the CAS and wake call
at 0x5ceeecf (see driver-notify). In particular 0x5ceee79 compares
the entire flags word with 8. Error alone sets write-closed. Adding
readable suppresses that closure unless hangup or writable also applies.
Read-half closure without hangup requires both 0x2000 and 1.

## Results and limits

Previously callers had to supply decoded bits. The new packed batch path
resolves opaque tokens and drives real Rust writer registration, wake and
repoll. 128 flag combinations in each profile match the target operand
projection for word, wake count and completion (256/256). A separate test
checks reserved tokens, multiple registrations and repeat delivery.
Eleven immediate mutations reduce agreement. neutral.log preserves the
initial ineffective mutation at 0x5ceee92. AND 0x21 cannot add bit zero
after scaling by four. Clearing bit five instead loses 128 rows.
Prior comparisons in replay.log, strict Clippy and allocator checks pass.

No native pointer dereference, syscall, registration lifetime, timeout,
error handling, multiwaiter or full driver equivalence. The signal name
is inferred from a sticky byte. No normalization, compiled placement or
gate requested. Next trace timeout conversion and interrupted wait handling
in the same FDE.
