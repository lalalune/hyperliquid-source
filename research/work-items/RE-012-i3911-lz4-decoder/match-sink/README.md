# RE-012 #3911 | Sink position across widened LZ4 matches

Transport, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base 426929931de58989f36307b058c665458110dafe.

## Reproduce

Run at repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12, Capstone 5.0.7 and pyelftools 0.32. Static ELF reads and
offline Rust tests only. Cargo uses the crate's locked path dependencies.

    set -e
    p=research/work-items/RE-012-i3911-lz4-decoder/match-sink
    c=src/node115-tcp-stream-frame-lz4
    w=work/d25match
    mkdir -p "$w"
    for t in a b; do
        cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml" --target-dir "$w/$t" --test match_sink -- --nocapture >"$w/$t.log"
        grep '^case ' "$w/$t.log" >"$w/$t.cases"
        cmp "$p/rust.log" "$w/$t.cases"
    done
    sha256sum "$w"/{a,b}/debug/deps/match_sink-????????????????
    cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml" --target-dir "$w/a"
    PYTHONPATH=work/lzproof/py python3 -B "$p/check.py" "$w/a.cases" >"$w/log"
    cmp "$p/offline.log" "$w/log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: [terminal-literals](../terminal-literals) began at
position zero. The new tests/match_sink.rs sends 80 distinct literals,
a distance-80 match and a final 0xee literal before another frame.
The first high nibble and last low nibble force the slow path. The
[trace](offline.log) records the two FDEs, selected instruction bytes
at original ELF VAs and comparisons against [Rust output](rust.log).

The decoder at 0x477f8c0, reached via 0x64e7790 by the
[readers](../reader-call-sites), computes RBP = position + match
length at 0x477fd49. Above capacity it branches to 0x478006a.
For lengths through 32 with at least 32 bytes remaining, or 33–64
with at least 64 remaining, RDX becomes 32 or 64 respectively.
Otherwise 0x477ff00 selects exact length. The memmove through
0x64df568 at 0x477f9bb leaves RBP live. The store to rsp+0x50 at
0x477f9d0 publishes RBP. The final literal needs one more byte
at 0x477fc76 and the helper at 0x477e5c0 addresses base + position.

Test results: 47 successes, 20 match capacity errors and nine final
literal capacity errors agree across all 76 fixtures. Substituting
destination + copy width for RBP changes all four negative controls.
All 14 Rust tests passed. Both debug test executables hashed to
3698f83da4c6b3f6343aed61ba4853b06e9388413bdbbae6c5911dd78a6e8e3e.
The initial replay stopped at the alignment nop after 0x477fef7.
Skipping that nop allowed the exact-width fallback to be checked.

## Limits

The static replay starts at 0x477fd41 with decoded lengths and assumes
the seed is already written. It interprets the selected arithmetic,
branches and sink store, models memmove by snapshot and applies the
one-byte final literal rule manually. Unused reloads are placeholders.
It checks visible output, capacity and Rust stream consumption. It
does not compare spare allocation contents, token parsing, async I/O,
allocator identity or native stream recovery. No code masks, new byte
registration or gate. Next check the overlapping vector and scalar paths.
