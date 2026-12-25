# RE-012 #3911 | Fast token distances through the Display table

Transport, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and source base e8f182def002834f4ad3df78c1612e2a3cc76654.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.32 and rustc 1.95.0 (59807616e). Offline only. Use fresh
Cargo targets with the crate's locked path dependencies.

    set -e
    c=src/node115-tcp-stream-frame-lz4
    p=research/work-items/RE-012-i3911-lz4-decoder/fast-distance
    w=work/3911distance
    mkdir -p "$w"
    for i in a b; do
        cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml" --target-dir "$w/$i" --test fast_distance -- --nocapture > "$w/$i.log"
        grep '^case ' "$w/$i.log" > "$w/$i.rows"
        cmp "$w/$i.rows" "$p/rust.log"
    done
    sha256sum "$w"/{a,b}/debug/deps/fast_distance-????????????????
    cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml" --target-dir "$w/a"
    PYTHONPATH=work/lzproof/py python3 -B "$p/check.py" "$w/a.rows" > "$w/out"
    cmp "$p/offline.log" "$w/out"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: [fast token replay](../fast-tokens) covered successful
short matches. This check connects both distance exits to the actual
formatter arguments and their distinct data references. See [raw ELF
instructions, FDEs, table cells and strings](offline.log). The RPC
reader at ELF VA 0x5ab57d5 uses slot 0x64e7790 for the decoder
[0x477f8c0,0x4780322). Each first token has 5 through 14 literals,
a four-byte match, capacity 35 and at least 23 compressed bytes.

At 0x477fa63 the two-byte little-endian load follows the literal run.
Zero branches at 0x477fa6a to 0x477ff5e and sets R14D to 3. Otherwise
0x477fa70 adds the literal count to RBP. A borrow from subtracting
the distance branches at 0x477fa79 to 0x477ff4f and sets R14D to 4.
Equality is valid. Both exits reach 0x4780096. Assuming normal return
from deallocation, 0x47800ab writes the tag at rsp+0x40. The argument
at rsp+0x88 pairs that address with the formatter loaded via slot
0x64eaff0 before the call to 0x477e770. See [result stores](../result-writes).

The formatter FDE [0x4753c10,0x4753ce0) dispatches via signed offsets
relative to 0x7dfbd4. Tag 3 selects 0x4753cae and 29 bytes at 0x7dfc2e.
Tag 4 selects 0x4753c7c and 62 bytes at 0x7dfc4b. The strings identify
the Rust ZeroOffset and History categories respectively. The replay
reads both from the authenticated image and compares the branch outcomes
with [Rust results](rust.log) from tests/fast_distance.rs.

Test results: 60 cases matched across 10 zero distances, 30 distances
beyond history and 20 valid matches. Swapping tags, reversing byte order
and rejecting equality each change the comparison. The Rust stream
reader also consumed a following raw frame in all cases. All 17 crate
tests passed. Paired debug test binaries had SHA-256
c56f4014f1a65007b36ad25bd2162c2640bb94302be02d16a38e3d45ac722e28.

## Limits

The static check models only distance classification for the stated
fast inputs. Success payload and stream recovery are Rust assertions.
It excludes allocator internals, dynamic formatting writes, async
recovery, and full compiled identity. No captured execution, masks,
new registered window or gate proposed. Next compare the corresponding
slow distance exits under extended match lengths and output exhaustion.
