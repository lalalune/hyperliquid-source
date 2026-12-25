# RE-012 #3911 | Consecutive short LZ4 tokens and the slow sink

Transport, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and source base b53552f07e2a0bab7488996cf4f47cf1bdbe9caa.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.32 and rustc 1.95.0 (59807616e). Offline only. Use fresh
Cargo targets with the crate's locked path dependencies.

    set -e
    c=src/node115-tcp-stream-frame-lz4
    p=research/work-items/RE-012-i3911-lz4-decoder/fast-tokens
    w=work/3911fast
    mkdir -p "$w"
    for i in a b; do
        cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml" --target-dir "$w/$i" --test fast_tokens -- --nocapture > "$w/$i.log"
        grep '^case ' "$w/$i.log" > "$w/$i.rows"
        cmp "$w/$i.rows" "$p/rust.log"
    done
    sha256sum "$w"/{a,b}/debug/deps/fast_tokens-????????????????
    cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml" --target-dir "$w/a"
    PYTHONPATH=work/lzproof/py python3 -B "$p/check.py" "$w/a.rows" > "$w/out"
    cmp "$p/offline.log" "$w/out"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: [earlier overlap replay](../overlap-sink) began inside the
slow match. This packet starts at ELF VA 0x477f93c inside the decoder
FDE [0x477f8c0,0x4780322) after capacity allocation. The RPC read
at 0x5ab57d5 reaches it via 0x64e7790 (see [xrefs](../reader-call-sites)).
The [static trace](offline.log) records both FDE hashes, raw bytes, and
each row as match length, terminal length, remaining capacity at the
second token, number of fast matches and returned bytes.

The saturating subtractions at 0x477f94f and 0x477f962 establish two
exclusive bounds. With both nibbles under 15, the comparisons at
0x477fa10 and 0x477fa1e require more than 34 output bytes and more
than 18 input bytes remaining, including the token. For distance at
least match length, 0x477fa5a copies 16 literal bytes speculatively
and 0x477fbc9..0x477fbdb transfers 18 match bytes via two loads before
either store. At 0x477fbeb the back edge carries logical input and
output positions in R13 and RBP. The slow entry at 0x477fc00 spills
RBP at rsp+0x50. In these fixtures the positions are (13,14) or
(20,18+n), depending on the second token's eligibility.

Test results: 60 [Rust outputs](rust.log) from tests/fast_tokens.rs
match, 50 with one fast match and 10 with two. Three altered vector
stores change output. All 16 crate tests passed. Both debug test
binaries hash to 6142d563531849ecbe5b75d7d2b0f50a80ff50ebdb34f8654ea9f86cb5add4d5.
An initial 12-byte tail with n=18 and room=33 correctly returned Output
(34 needed). The successful matrix uses tails 9 through 11.

## Limits

The static interpreter models only reached operations and live flags,
using synthetic disjoint addresses and a nonzero fill for unused sink
bytes. After the spill it applies the prior [match](../match-sink) and
[terminal](../terminal-literals) logical rules for the fixed suffix.
Rust verifies visible output. Fast path selection comes from target
control flow alone. No native execution, new compiled target comparison,
normalization, registration or gate claim. Next trace zero and excessive
distances through the error formatter.
