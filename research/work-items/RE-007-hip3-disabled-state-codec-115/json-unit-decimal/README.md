# RE-010 #3920 HIP-3 unexpected integer and decimal values

DEX registry on Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base e878a1d6252b0300dfe136da3fba718a5b8425ef plus this change in
src/node115-hip3-disabled-state-codec (existing lockfile).
Change types: non-ui.

## Reproduce at this revision from repository root

    C=src/node115-hip3-disabled-state-codec
    P=research/work-items/RE-007-hip3-disabled-state-codec-115
    D=$P/json-unit-decimal
    cargo test --offline --locked --manifest-path $C/Cargo.toml
    cargo clippy --offline --locked --manifest-path $C/Cargo.toml --all-targets -- -D warnings
    rustfmt --edition 2021 --check $C/src/lib.rs $C/tests/numeric.rs $D/probe.rs
    python3 $P/json-unit-magnitude/replay.py
    python3 $D/replay.py | cmp - $D/offline.txt

## Evidence

Runtime logs: offline.txt has complete FDE disassembly, original ELF VAs,
source and body hashes, relocation records and comparisons. Python 3.12.3
and Capstone 5.0.7 read the pinned ELF. Only Rust probes run, with rustc
1.95.0 at opt 0 and 3 via the sibling json-unit-value harness.

Proof of change: previously Short stopped before calls 0x1d7649a and
0x3ef255a. The new read_unit_number continues through both corresponding
834-byte FDEs at 0x1d75ea0 and 0x3ef20f0 for integer and fractional
payloads. Inferred diagnostic names follow the two qword stores at +0x2c7.
Positive integers take tag 1. NEG followed by JS selects tag 2 including
the minimum signed integer. Otherwise tag 0 uses the split unsigned
conversion with the sign bit set, preserving negative zero. The probe
checks the raw payload against the two SSE lanes with target bias data.
Tag 3 is an error pointer. The probe compares its selected code only.
A bare point at EOF selects 5 and a non-digit after it selects 13.

The decimal loop stores the next cursor at +0x12c after checking capacity.
The call at +0x2e5 through 0x64e1338 reaches 0x5c52460..0x5c525b3.
Extra digits advance the cursor while preserving RCX and R8D, inferred
as significand and decimal scale. The helper can therefore accept a
fraction whose very first digit overflows. E/e stays unread at the
exponent handoff (probe-only tag 4). Both paths use slot 0x64e1330.
The independently compiled decimal literals match 2472/2472 raw bytes at
0x945558, without masks. The probe locates the unique sequence by decimal
values and rejects a one-bit change. Already registered under
node115-i11363-dobj-w1-945558. No duplicate registration requested.

Test results: 25 crate tests and Clippy passed. Both copies match
4939/4939 cases per optimization, including sign boundaries, low bits
around 2^63, fraction overflow and 650 small decimals. Mutating the
negative zero rule, threshold and discarded scale broke 2, 2 and 58
cases respectively. This is a bounded static branch comparison.
No native error allocation, whole function identity, vtable, cleanup,
long integer, panic path or full gate claim. Next follow exponent
calls to 0x1d76760 and 0x3ef2820.
