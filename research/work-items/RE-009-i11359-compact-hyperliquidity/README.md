# RE-009 · #11359 · Recover compact Hyperliquidity range values and nested vectors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [prior projection](../RE-009-node115-rmp-hyperliquidity-root-projection/README.md)
establishes slot 22 at +0x3fc8, including its key, count and guard
streams. The value stream [22,0,1] was previously opaque. The new
static checks follow the value descriptor through both option branches,
the inner vector and the raw leaf writers. The map at 0x3c6c140
matches the native two-span template for 40-byte entries, value at +8.

## Observed value destinations

The signed overflow test at 0x45137f9 selects the absent arm only
for a first qword of 2^63. Both arms send their own qword marker to
[22,0,1,1]. The populated arm at 0x3916a90 sends the word at +24 to
a two-child quantity writer, then the vector at +0 to 0x3d69a40.

Each present vector has a length word at +16 and data ID at +8.
Every 24-byte element visits 0x39169d0. The first child is an option
with a dword test for 1 at +0 and payload word at +8. The second
uses +16 and a no-write sibling. The two populated outer vector
lengths and all inner markers accumulate into their own streams.
Absent outer values and empty present vectors are distinct.
The new byte-stream helper preserves a skipped child separately
from a visited child writing zero bytes.

## Checks and limits

The wrapped map test interleaves populated, absent and empty values,
including separate backing vectors and an absent inner payload. Tests
check the entire expected nested shape, raw stream preimages and
the independent embedded guard. Unknown inner tags, duplicate map
keys, absent allocations, short vectors and nonempty map trees
remain outside this fixture projection. The raw field names within
the range are unresolved. No authentic merged checkpoint was used.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-hyperliquidity
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONPATH=research/work-items/RE-009-node115-rmp-hyperliquidity-root-projection python3 -B -c 'import verify; verify.native()'
python3 -B "$p/check.py"
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
