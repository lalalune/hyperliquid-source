# RE-009 #3910 storage | Payload arrays through ring return

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2fb79ba50ce05f1cb01c6b8db1f18166cc532a69. Independent MIT Rust in
src/node115-snapshot-selectors/lib.rs with unchanged Cargo.lock.

## Reproduce

From repository root with Python 3.12, Capstone 5.0.7 and rustc 1.95.0

    d=research/work-items/RE-009-node115-explicit-snapshot-singleton
    python3 $d/payload-arrays/verify.py
    python3 $d/ring-traversal/verify.py
    for mode in '' --release; do cargo test --offline --locked $mode --manifest-path src/node115-snapshot-selectors/Cargo.toml; done

## Evidence

Change types: non-ui
Proof of change: ring-traversal stopped at discard_field. The new fixture
routes finish_selector through that same ring and discard_snapshot_payload
to all inner calls and releases before worker return. Earlier nested-drop-descriptor
described the first 200-byte traversal. Drop sibling equivalence compared
two target bodies. Neither implemented both normal paths in this crate.
Test results: regression.txt and offline-log.txt include actual Rust and
expected trace hashes, input hash and repeated library builds at opt 0/3.
Runtime logs: offline-log.txt. Only synthetic Rust executes.

instructions.txt freezes ELF VA bytes from 0x24a9b70 and 0x24aa210 through
+0x223 inclusive. Full 952-byte FDE hashes are logged. Both ring sites
(+0x7f and +0xbb) are checked against ring-traversal/instructions.txt.
NEG overflow selects two triples at offsets 8 and 32. JNO selects three
at 0, 24 and 48. These are inferred capacity, base and length. Only the
ordinary first capacity is retained across calls. All five loops pass
record+32 for zero or +8 otherwise to 0x230af10. Step and capacity scale
are 208 and 200 respectively by helper. Nonzero capacity releases via
slot 0x64df4a0 after each loop, including empty arrays. Last release
tail-jumps. The caller separately frees its ring.

## Limits

3,000 cases per build, eight single-bit changes affecting expected traces.
Synthetic extremes test wrapping arithmetic only. An initial +0x8a ModRM
mutation escaped operand-value comparison. Frozen instruction equality
covers it separately. The stride control uses +0x8b. Initial fixture
address overflow was corrected to wrap at 64 bits. The oracle derives
operands from fixed normal blocks with manually traced branch structure.
Valid bounded inputs assumed. Inner calls, unwind and actual allocation
remain opaque. No compiled placement, masks or gate requested. Next
resolve 0x230af10 shared with retained output cleanup.
