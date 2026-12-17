# RE-002 · Tokio runtime helpers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Final equal | Fields |
|---|---:|---:|---:|
| 0x152b580..0x152b624 | 140 | 164 | 6 |
| 0x15cb360..0x15cb37e | 26 | 30 | 1 |
| 0x15df220..0x15df29f | 101 | 127 | 7 |
| 0x15e0140..0x15e0171 | 41 | 49 | 2 |
| 0x24b2580..0x24b2624 | 141 | 164 | 6 |
| 0x2ab87b0..0x2ab882f | 101 | 127 | 7 |
| 0x2abcb20..0x2abcb9f | 101 | 127 | 7 |
| 0x2abfd20..0x2abfded | 178 | 205 | 7 |
| 0x2ac0fb0..0x2ac0fe1 | 41 | 49 | 2 |
| 0x2b41b50..0x2b41b6e | 26 | 30 | 1 |
| 0x5a8d2d0..0x5a8d2ee | 27 | 30 | 1 |

These eleven new FDEs match all 1,102 bytes after 47 placements.
The [replay](rebuild.py) reads unlinked ELF sections from two
existing builds of the [Tokio 1.53.1 runtime probe](../RE-002-node115-tokio-runtime-link/).
The source files, Cargo lock and all four object files are pinned.
Each root supplies the same 923 matching unlinked positions.

## Placement and limits

Predictions exclude every measured interval. The 127-byte
EnterGuard follows the helper pattern in 0x5cdd3c0 and the
optional scheduler Handle uses the two relative Arc slots.
The two Handle destinations come from calls in 0x15d6fd0 and
0x2ae1690. Each guard selects the nearer Handle. The two cleanup
functions share the panic references in 0x5ce0da0. Two separate
pairs of task callers identify their direct calls, again by
proximity. These proximity rules are placement hypotheses.

The 205-byte driver uses two distinct Arc slots, the imported
close slot, deallocation and unwind. The 30-byte Weak bodies
call the same deallocator. The compiler also emits identical
instructions for Arc::drop_slow. In particular, 0x5a8d2d0 is
a matching generic helper with no claim of Tokio ownership.
This packet identifies neither the unique source type nor a
unique dependency version. No transitive or node-wide claim
is made.

[Verification](verify.py) parses ELF64 section headers and RELA
records independently, checks Capstone field locations and compares
every byte. It rejects 47 shifted operands, 130 alternative bindings
and 1,102 one-bit corruptions. All comparisons are unmasked.

## Offline replay

From the repository root use Rust 1.95.0, the runtime probe's cached
dependencies, GNU readelf, Python 3.14, pyelftools 0.33 and Capstone
5.0.7. The build runs only when preparing new compiler roots. The
recorded checks reuse saved objects from separate build roots.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-runtime-helpers-link
probe=research/work-items/RE-002-node115-tokio-runtime-link
d="$(mktemp -d)"
git show 90e0963d5bc14d6950d6cc3f4abd5d0ef5c54b24:research/byte-windows.json > "$d/windows.json"
for rep in a b; do
    export CARGO_TARGET_DIR="$d/$rep" CARGO_BUILD_JOBS=1
    bash "$probe/compile.sh"
    old="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
    python3 -B "$p/rebuild.py" --registry "$d/windows.json" --input-root "$old"
done
python3 -B "$p/verify.py" --registry "$d/windows.json" --input-root "$old"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change type is non-UI. [Comparison](linked-comparison.json)
records all field destinations and control hashes.
[Offline log](offline.log) records both object replays, hashes and
negative checks. No node execution or network activity was used.
