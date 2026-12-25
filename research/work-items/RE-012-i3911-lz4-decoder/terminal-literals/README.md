# RE-012 #3911 | Terminal literal writes at the LZ4 sink cutovers

Transport, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and working base 14d534a833698b56c584e9e13c5a01e25bcde84c.
The new Rust integration test is in
src/node115-tcp-stream-frame-lz4/tests/terminal_literals.rs.

## Reproduce

From repo root with Linux x86-64 rustc 1.95.0 (59807616e), locked
path dependencies, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.32.
Only offline Rust tests run. The node is read as ELF data.

    set -e
    p=research/work-items/RE-012-i3911-lz4-decoder/terminal-literals
    c=src/node115-tcp-stream-frame-lz4
    w=work/3911lit
    mkdir -p "$w"
    for t in a b; do
        cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml" --target-dir "$w/$t" --test terminal_literals -- --nocapture >"$w/$t.log"
        grep '^case ' "$w/$t.log" >"$w/$t.cases"
        cmp "$p/rust.log" "$w/$t.cases"
    done
    sha256sum "$w"/{a,b}/debug/deps/terminal_literals-????????????????
    cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml" --target-dir "$w/a"
    PYTHONPATH=work/lzproof/py python3 -B "$p/check.py" "$w/a.cases" >"$w/log"
    cmp "$p/offline.log" "$w/log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: the [result slice](../result-writes/README.md) took
the sink position as an input. This packet checks the first terminal
literal sequence, starting from zero, through the helper at ELF VA
[0x477e5c0,0x477e6d4). The FDE covers 276 bytes, without LSDA.
[Raw trace](offline.log) includes the entire helper, caller operands,
actual copy spans, expected bytes and hashes. The [Rust log](rust.log)
records literal count, capacity, length and hex payload or failure.

The low nibble 15 takes 0x477fa0a to 0x477fc00. A zero high nibble
bypasses the helper. For a nonzero run, 0x477fc76 compares its length
with remaining capacity. Above capacity goes to 0x478008a and tag
zero. Otherwise the caller passes the same count in RDX and RCX at
0x477fc8e. After copying, 0x477e67c adds RCX to position and 0x477e681
stores it at sink+16. Terminal input leads to 0x477ff73.

| Literal count | Writes for the first run |
|---|---|
| 1 | first byte |
| 2–3 | first byte then first and last two bytes |
| 4–7 | first and last four bytes |
| 8–16 | first and last eight bytes |
| 17–32 | first and last sixteen bytes |
| 33 and up | memcpy through 0x64df508 |

Test results: 13 crate tests passed. Both debug test executables hashed
to a9e1af6a3be181eda7dc5ab3bb6bb47b98e675307643f5ac537676b33ffb5038.
For sizes 0–34, 269–271 and 524–526 both builds agree with 82 success
rows (exact and 39 spare bytes) and 40 one-short errors. Redirecting
the trailing store to offset zero leaves holes at 3, 7, 16 and 32.
All 122 host reads preserve a following raw frame.

## Limits

The replay interprets inline copy branches and memory operands from
the authenticated helper. It assumes the caller's decoded run count,
the observed zero initial position and standard memcpy semantics.
The extension boundaries exercise the Rust parser. No independent
extension-loop execution, allocator comparison, async cancellation,
or native next-frame behavior is claimed. Capacity is checked on
this Rust build. No text masks, new identity windows or gate changes.
Next follow the sink position after a match preceding the final run.
