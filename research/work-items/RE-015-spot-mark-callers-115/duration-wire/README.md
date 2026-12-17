# RE-015 #3909 • Shared pxdg/mpcg price error entries

Global configuration, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 353505fc6bf05dea6be42ff0c8ed7430da5ce36d. Independent MIT Rust,
src/node115-spot-mark-codec with unchanged Cargo.lock and no dependencies.

## Evidence

Change types: non-ui

Proof of change: the crate previously stopped at PriceKey. PriceErrorDuration
now appends the two-element tuple identified in duration-owners and
tuple-consumers. The successful value path at ELF VA 0x2d4f0a0..0x2d4f464
takes the value in RSI and serializer in RDX. At +0x1f through +0x2a,
XOR 1, shift 4 and OR 83 turn mode byte +0x1b (0 or 1) into 93 or 83.
The latter mode interleaves three labels with values. 0x2d4f12f
loads raw bits at offset zero. CB and BSWAP at 0x2d4f13f and 0x2d4f157
preserve the binary64 payload. Dword zero at value offsets 8 and 20
selects nil, inline at 0x2d4f247 or through 0x226a3b0. Otherwise
0x2d4f1e4 and 0x2d4f222 call 0x227e5c0.

| Value | Present | Absent last | String writer |
|---|---|---|---|
|0x2d4f0a0|0x227e5c0|0x226a3b0|0x25e8bf0|
|0x38dbef0|0x41b0e20|0x41997b0|0x41c6610|
|0x4d9cfe0|0x5307170|0x52f0170|0x57cf5d0|

The three present paths use RIP slots 0x64e1158 and 0x64e1160
(relative addends 0x1628bc0 and 0x162a760) on the field pointer and
pointer +4. Between these calls they pass 0x54 (T) to vtable +0x20.
The three initial slots resolve to 0x21f3630, 0x41258d0 and 0x526e1a0.
This supports a date/time interpretation. Rust accepts the already
formatted text. Calendar conversion and actual runtime dispatch remain
unproved. 0x25e8bfe, 0x25e8c28 and 0x25e8c62 compare byte lengths
against 32, 256 and 65536. 0x41c6610 instead uses 0x3d52310 for
fixstr and selects DA/DB by SETB then XOR DB. Synthetic long strings
exercise the writer only. Above u32::MAX the Rust API rejects input
before writing, a local guard outside the claimed domain.

## Reproduce

Test results: Linux x86-64 rustc 1.95.0, Python 3.12.3 and Capstone
5.0.7 detail mode. From root with work/ available run

```sh
p=research/work-items/RE-015-spot-mark-callers-115
q=$p/duration-wire
python3 -B "$p/pair-and-scalar/replay.py" | cmp - "$p/pair-and-scalar/raw.log"
python3 -B "$p/tuple-consumers/replay.py" | cmp - "$p/tuple-consumers/offline.log"
python3 -B "$p/duration-owners/replay.py" | cmp - "$p/duration-owners/offline.log"
python3 -B "$q/replay.py" | cmp - "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
(cd src/node115-spot-mark-codec && cargo fmt --check && cargo test --locked --offline && cargo clippy --offline --locked --all-targets -- -D warnings)
```

Runtime logs: offline.log retains 13 decoded FDEs, raw bytes, file
offsets, hashes, relocation records and probe samples. checks.log retains
focused results. The replay compiles only independent Rust with rustc
--edition=2021 -O in temporary work/ storage. The static oracle extracts
the nativePx prefix, mode operations, labels, float and nil markers and
string headers from the first target family, then models byte order and
branch selection. 224/224 entries agree over 2,119,216 bytes, no masks.
Each final-byte flip differs. Cases cross both modes, four time-presence
masks, four float patterns including negative zero and NaN, and seven
length inputs (irrelevant when first time absent). Seven Cargo tests pass,
including a Mark pair. No captured execution, compiler identity comparison,
registration or gate change. Allocation, error propagation and collection
ordering remain open. Next inspect fractional second selection at 0x162a760.
