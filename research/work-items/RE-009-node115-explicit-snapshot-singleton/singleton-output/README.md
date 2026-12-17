# RE-009 #3910 storage | Singleton cleanup and output dispatch

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on df109208803c8a7ee34ac35da0f0319b723c6237. Independent MIT Rust in
src/node115-snapshot-selectors/lib.rs, existing Cargo.lock.

## Reproduce

On Linux x86-64 from repository root with Python 3, Capstone 5.0.7 and
rustc 1.95.0 run

    d=research/work-items/RE-009-node115-explicit-snapshot-singleton
    python3 $d/singleton-output/verify.py
    for v in parser-continuation/verify.py wrapper-admission/replay.py consumer-join/verify.py; do python3 $d/$v; done
    for mode in '' --release; do cargo test --locked --offline $mode --manifest-path src/node115-snapshot-selectors/Cargo.toml; done
    sha256sum artifacts/node/115/hl-node

offline-log.txt includes the first run and source digest. regression.txt
contains subsequent summaries and digests. Only new Rust runs as a fixture.

## Evidence

instructions.txt covers focused ELF VAs with raw bytes. Seven complete FDEs
and hashes are checked by snapshot_selection_static via wrapper-admission.
Worker-relative +0x112 builds 0x8000000000000001. At +0x370 only equality
skips the +0x37c call on the stack+0x50 insertion result. The zero byte-25
path traverses the retained third record from consumer-join. Counter setup
increments the length before comparing with one. The +0x3c0 calls pass
base+24 then advance by 200. A nonzero first word triggers release via
0x64df4a0 with size first_word*200 even for zero length. Both paths advance
16 to the singleton end and release that pair via +0x418.

Wrappers 0x273bb10/0x273bd20 save RDX/RCX and pass them in stack slots
read at worker rsp+0x2e0/+0x2e8. At +0x43b normalized mode one uses
the context and a reference to the accumulator reference with descriptor
0x642cd30. Otherwise only the accumulator reference and 0x642cd18 apply.

| Workers | Result cleanup | Plain output | Contextual output |
| --- | --- | --- | --- |
| 0x22b6490, 0x22b7d50 | 0x22f9a90 | 0x26a5100 | 0x26a5f70 |
| 0x22b6cd0, 0x22b7510 | 0x22fa360 | 0x26a6650 | 0x26a5890 |

The +0x544 test skips the first indirect slot on null. Helper identities
and ownership roles remain inferred. No indirect target resolution claimed.

## Implementation and comparison

Previously join_selector returned with pending cleanup. output_selector
now drives ordered cleanup and output effects on normal singleton returns.
The fixture supplies disjoint storage and opaque handles. The static oracle
uses reviewed control flow with decoded branch targets, constants, slots,
strides and direct edges. All 3000 ordered traces matched without masks
at opt 0 and 3 with repeatable library hashes. Seven single-bit changes
altered traces. The high capacity and near-wrap address exercise arithmetic
only and make no claim of reachable allocations. The tests include empty
allocated storage, sentinel neighbors, null handles and high-only mode bits.

No target execution, compiled body identity, registration or milestone
claimed. The effect boundary excludes actual pointer layouts, helper
internals, unwind and accumulator destruction. Next trace the discriminator
at +0x551 and both accumulator cleanup branches through worker return.
