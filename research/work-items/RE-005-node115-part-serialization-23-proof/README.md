# RE-005 #3907 — serialization worker 23, direct u32 slow decode

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `9ec5f780ecdb112366fdb99e1096568d990782c7`. Addresses below are ELF virtual
addresses before load bias. The FDE record addresses also equal file offsets.

## Question and change

Can the standalone Rust reader reproduce the shared slow callee on inputs
excluded by both wrapper call sites? At base, the no_std crate (core only,
no Cargo dependencies) and its synthetic seven-word probe exposed only
little-endian wrapper behavior. The existing node115.rs and
target_behavior_115.rs exercise that relation. The earlier RE-005-node115-u32-reader-rust
packet froze wrapper expectations. RE-005-node115-u32-varint-reader describes
the slow branch, including its endian select.

Added read_u32_slow in src/node115-u32-varint/src/lib.rs and direct tests in
tests/slow.rs. The charged wrapper delegates short reads with flag zero.
The direct helper shares marker decoding, accepts the raw flag and always
commits a present marker. Its caller owns charging.

## Observations

offline.log retains Capstone Intel disassembly, bytes, FDE and text hashes.
The verifier reads PC-relative starts and extents directly from .eh_frame,
checks direct jump destinations against decoded boundaries, and resolves
the two wrapper calls at 0x2cd7a60 and 0x58211f0 via R_X86_64_RELATIVE
slot 0x64e7f70. Both take the slow branch at length <=4 with EDX zero.
At 0x5822490 the cursor pair is updated before classification. The signed
table at 0x935c14 maps 251 and 252 to total-length guards 3 and 5.
Shortfalls subtract the original length. The successful loads use ROL CX,8
or BSWAP EAX followed by TEST DL,DL and CMOVE from the unswapped register.
Markers 253 through 255 pass 2 and respectively 3, 4, 12 via slot 0x64e7f78
to 0x5822700, which writes tag 3 and the two argument bytes.

## Interpretation and limits

For the direct callee any nonzero DL selects big endian. For example,
fc 81 23 45 fe yields 0x812345fe with DL=2 and 0xfe452381 with DL=0.
A five-byte fd prefix loses one byte on direct rejection and zero in the
wrapper. The verifier compares compiled Rust tag, active value or error
detail, pointer delta and remaining length with a static model for every
marker, length 0..6 and flag 0..255 using one asymmetric payload. Empty
rows repeat per marker. Swapping the actual first two table entries in a
private copy must fail even though both destinations remain valid blocks.

No captured execution, ABI equivalence, exhaustive payload coverage or
claim of a big-endian production caller. Other flag values probe the
machine predicate only. The catalogue already credits both wrappers,
slow reader and constructor. No new registerable bytes or gates. A further
question is whether any other caller supplies nonzero DL.

## Evidence

Change types: non-ui

Test results: nine Rust tests passed, including two new tests. The existing
compiled wrapper check passed 148800 evaluations. Direct comparison passed
458752 rows. make doctor passed during initial checkout inspection.
make verify reached tools/verify_packets.py after passing artifact, signature
and import checks, then the 180-second shell deadline terminated it.
Full repository verification remains open. Boat synced main before edits.

Proof of change: run from the repository root on Linux AMD64 with Capstone
5.0.7 and Rust 1.95.0. Only independently compiled Rust runs.

    p=research/work-items/RE-005-node115-part-serialization-23-proof
    CARGO_TARGET_DIR=$PWD/work/target23 cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-u32-varint/Cargo.toml
    RUSTC=$(rustup which --toolchain 1.95.0 rustc) python3 tests/test_u32_reader115_rust.py
    python3 "$p/verify.py" >work/trace23
    cmp work/trace23 "$p/offline.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Runtime logs: rust.log contains Cargo and wrapper test output with the
checkout prefix removed. offline.log records the direct comparison and
corrupt-table rejection. probe.rs emits seven bytes per row to verify.py.
