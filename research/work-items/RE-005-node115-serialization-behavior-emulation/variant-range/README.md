# RE-005 #3907 · Which fields and writers handle UnexpectedVariant?

Serialization, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c23fd3faf7b555cf7fa79083030efb9059c2cf0d.

## Reproduce

Bash from repository root with Python 3.12.3, Capstone 5.0.7,
rustc and Cargo 1.95.0. The target is read as data. The probe
runs locally. Replay imports comparison logic from nonzero-display.

    set -eu
    p=research/work-items/RE-005-node115-serialization-behavior-emulation/variant-range
    mkdir -p work/i3907
    for n in a b; do
        d=work/i3907/variant-range-$n
        cargo build -q --offline --locked --release --manifest-path src/bincode-fork/Cargo.toml --target-dir "$d"
        rustc --edition 2024 -C panic=abort -O -L dependency="$d/release/deps" --extern bincode_fork="$d/release/libbincode_fork.rlib" "$p/probe.rs" -o "$d/probe"
    done
    cmp work/i3907/variant-range-{a,b}/probe
    python3 -B "$p/replay.py" work/i3907/variant-range-{a,b}/probe >work/i3907/variant.log
    cmp "$p/offline.log" work/i3907/variant.log
    cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml --target-dir work/i3907/test
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: Prior list and range checks begin at 0x1609100.
Here the ELF VA dispatch word at 0x46a880 leads to 0x1608c29.
Three calls through r12 at 0x1608c85, 0x1608ca1 and 0x1608cbf use
the string pair at +8, allowed reference at +24 and a spilled pointer
to the u32 at +4. The corresponding method slots resolve as follows.

| Slot | Entry | Observed behavior |
| --- | --- | --- |
| 0x6403240 | 0x1609310 | Tail dispatch via 0x64df700 to 0x1689750, quote via write_char, name via write_str |
| 0x6403260 | 0x1609100 | Null first word selects inline bounds, non-null selects slice including length zero |
| 0x64031c0 | 0x1608170 | Indirect found value, also used for range maximum |

Runtime logs: [offline.log](offline.log) contains the versions, hashes,
RELATIVE slots, FDE extents, visited bytes and every matched trace.
Rows give found, kind (0 range, 1 list), bounds or elements, mode
(0 Debug, 1 pretty Debug, 2 Display, 3 alternate Display), one-based
failure index or zero, result byte and hex writes prefixed c for
character or s for string. Only the terminal writer is synthetic
within the formatting chain.

## Implementation and comparison

Test results: 143 crate tests passed. Two identical release probes
each matched 697/697 traces, including 649 failed writes and 24
one-past controls. The Rust probe decodes fixed-width Result tags
2, 251 and u32::MAX and constructs three list fixtures. Mutating
the found displacement, either of two field lengths or the opening
quote independently changes the trace.

All 14 existing compiled bodies match raw over 8,161 bytes with zero
masks. Five direct calls decoded independently from placed Rust bodies
connect both list branches to 0x1609640 and three element calls to
0x1608170. Replay visits 130/130 instructions of 0x1609100 and
137/138 of 0x1609640. These counts are local to the two FDEs.

## Results and limitations

These are historical compiled placements and sysroot comparisons.
The fresh builds establish behavior only. Synthetic target records
do not prove producer identity, real type names, string escaping,
unwind handling or whole-program linking. No new registration or
gate. Initial catalogue-check failed at tools/byte_progress.py:390
on an unpinned comparison. Next locate a concrete tag 5 producer
and compare its emitted record and referenced bounds.
