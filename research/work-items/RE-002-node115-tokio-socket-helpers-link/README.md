# RE-002 · Tokio TCP socket helpers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Final equal | Fields |
|---|---:|---:|---:|
| 0x15ae1e0..0x15ae258 | 88 | 120 | 8 |
| 0x16f3e80..0x16f3f48 | 154 | 200 | 13 |
| 0x174fda0..0x174fe18 | 91 | 120 | 8 |
| 0x26b65c0..0x26b6688 | 150 | 200 | 13 |
| 0x2ac8b40..0x2ac8bb8 | 88 | 120 | 8 |
| 0x2e6b220..0x2e6b2e8 | 155 | 200 | 13 |
| 0x2e6b2f0..0x2e6b3b8 | 156 | 200 | 13 |

All 1,160 positions in these seven new FDEs match after 76
placements. The unlinked compiler sections had 882 matching
positions. The [replay](rebuild.py) checks the original inputs
and object hashes from [client deadlines](../RE-012-node115-client-deadlines/)
and the [Tokio 1.53.1 TCP probe](../RE-002-node115-tokio-semaphore-link/probe/).

## Placement and limits

No measured code supplies a destination. The three 120-byte
connect_mio cleanups use the nearest of three 80-byte optional
stream drops. Its +8, +37 and +62 calls identify the poll and
registration helpers. The remaining references are imported
close, unwind and panic cleanup.

The four 200-byte PollEvented cleanups use the nearest previously
matched deregistration, I/O error and registration bodies of the
expected lengths. The message, caller location and expect-failure
slot agree across all three poll helpers. The proximity rule is
inferred and tested against full linked bodies. This does not
identify a unique generic type, crate version or full build.

[Verification](verify.py) independently parses ELF sections and
relocation records and checks Capstone operand positions. It rejects
76 shifted fields, 794 alternative placements and 1,160 one-bit
corruptions. All comparisons are unmasked.

## Offline replay

Use Rust 1.95.0 with cached dependencies, GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. Both client roots were built
from this archive. Both TCP probe objects come from earlier
independent build roots. Neither probe nor the node was executed.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-socket-helpers-link
tcp=research/work-items/RE-002-node115-tokio-semaphore-link/probe
client=research/work-items/RE-012-node115-client-deadlines
base=90e0963d5bc14d6950d6cc3f4abd5d0ef5c54b24
d="$(mktemp -d)"
mkdir "$d/source"
git archive "$base" src "$client" "$tcp" | tar -x -C "$d/source"
git show "$base:research/byte-windows.json" > "$d/windows.json"
export RUSTFLAGS=-Csave-temps CARGO_BUILD_JOBS=3
for rep in a b; do
    dir=$d/$rep
    mkdir -p "$dir/objects"
    cargo +1.95.0 build --release --offline --locked --bins --target-dir "$dir/client" \
        --manifest-path "$d/source/$client/Cargo.toml"
    cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
        --target-dir "$dir/tcp" --manifest-path "$d/source/$tcp/Cargo.toml"
    cp "$dir/client/release/deps/"deadlines-*.deadlines.*cgu.0.rcgu.o "$dir/objects/"
    cp "$dir/tcp/x86_64-unknown-linux-gnu/release/deps/"tcpprobe-*.tokio-*.tokio.*cgu.02.rcgu.o.rcgu.o "$dir/objects/"
    python3 -B "$p/rebuild.py" --registry "$d/windows.json" --source-root "$d/source" --input-root "$dir/objects"
done
python3 -B "$p/verify.py" --registry "$d/windows.json" --input-root "$dir/objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change type is non-UI. [Comparison](linked-comparison.json)
records all field destinations and control hashes.
[Offline log](offline.log) records both object replays, hashes and
negative checks. No node execution or network activity was used.
