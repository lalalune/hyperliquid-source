# RE-012 #3911 | Forward overlap across the LZ4 vector cutover

Transport, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base fbd8f31edf30339103f2b70ade4d9b366c863108.

## Reproduce

Run at repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12, Capstone 5.0.7 and pyelftools 0.32. Static ELF reads and
offline Rust tests only. Cargo uses the crate's locked path dependencies.

    set -e
    p=research/work-items/RE-012-i3911-lz4-decoder/overlap-sink
    c=src/node115-tcp-stream-frame-lz4
    w=work/d25overlap
    mkdir -p "$w"
    for t in a b; do
        cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml" --target-dir "$w/$t" --test overlap_sink -- --nocapture >"$w/$t.log"
        grep '^case ' "$w/$t.log" >"$w/$t.cases"
        cmp "$p/rust.log" "$w/$t.cases"
    done
    sha256sum "$w"/{a,b}/debug/deps/overlap_sink-????????????????
    cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml" --target-dir "$w/a"
    PYTHONPATH=work/lzproof/py python3 -B "$p/check.py" "$w/a.cases" >"$w/log"
    cmp "$p/offline.log" "$w/log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: the [previous comparison](../match-sink) stopped at
nonoverlapping copies. For an established 48-byte prefix and valid
distance d in 2..48 smaller than the match length n, the decoder
at ELF VA 0x477f8c0 reaches 0x477fe10 from 0x477fd82. See
[reader xrefs](../reader-call-sites) and [instruction bytes](offline.log).
The new tests/overlap_sink.rs compares each reconstructed stream read
to the suffix repeated at period d, followed by a single 0xab literal.

The replay uses the preceding packet's authenticated FDE loader.
It follows 0x477fe10 through 0x477fed7 to the RBP commit at 0x477f9d0.
For these inputs 0x477fe52 and 0x477fe58 require n-1 and d each
at least 16 for vector copies. A zero remainder at 0x477fe67 selects
16 at 0x477fe70. Thus the loop at 0x477fe90 performs floor((n-1)/16)
copies when d >= 16. The scalar loop at 0x477feb0 copies the remaining
1–16 bytes, or the entire match below the distance threshold.
Each source starts d bytes behind the current destination. The replay
checks this for every load and checks each store against the next
unwritten position. Loads observe the preceding writes.

Test results: all 81 [Rust rows](rust.log) matched, including 53 mixed
and 28 scalar-only paths. Five controls substitute pre-match contents
for scalar or vector loads and all change the result. The crate passed
15 tests. Both debug test binaries hashed to
2f1ac3a57f8acb098750d675e0a54b6349aacf9b62d33587424ea4d9b8eaa853.

## Limits

The slice starts after length and distance validation with sink base
represented as zero, exact capacity 48+n+1, and the seed already copied.
The final literal uses the prior [sink rule](../terminal-literals).
Only the needed register widths and flags on these paths are modeled.
No distance-one fill, fast token path, allocator, async recovery, new
byte comparison, mask, registration or gate claim. Next check fast
token eligibility and its transition back to the slow sink.
