# RE-002 · Wave 20 B debug formatters

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [replay](rebuild.py) checks all 21 remaining formatting
wrappers in the [Wave 20 B census](../RE-001-node115-wave20-unattributed-b-census/).
The 18 Option and three Vec specializations retain their
unlinked release symbols, complete sections, offsets and
relocation geometry. Fifteen [partial peer placements](../RE-002-node115-collections-peer-relocations/)
and their rejected variants are verified against archived bytes
and mismatch offsets. Six callers retain the original census rows.

## Literal and virtual dispatch evidence

Read each literal from its symbol's actual offset and size.
The compiler puts the adjacent None and Some constants into a
single eight-byte section. These are distinct four-byte symbols.
The target has ten complete None and four complete Some occurrences.
The remaining six punctuation constants have their own complete
literal domains, with the counts in the [report](linked-comparison.json).

Every vtable trial checks the full unrelocated header and the
method relocation positions. The 48-byte PadAdapter table requires
three compiler-compatible method bodies. Of 229 correctly shaped
tables only 0x64078f8 passes this test. All 18 Option wrappers
use that table. The 32-byte Vec tables have reference-sized
payloads and one debug method each. Of 1,400 structurally eligible
tables, the 36 compatible with the concrete probe come first.
All three selected tables fall outside that strict subset. Their
addresses are 0x6482240, 0x64a17b0 and 0x64a1870. These establish
the encoded dispatch references only.

Direct Debug calls start with matching compiler sections, then
registered Debug or reference formatter sites and nearby FDEs.
Additional FDEs must lie within 16 entries of such a method,
share a six-byte entry prefix and have 16 to 512 bytes. Of the
36 calls, two use compiler-compatible candidates, 16 more use
registered sites and 18 use neighboring methods. The same symbol
always has one binding within a caller. No measured operand
supplies a trial destination.

## Results

All 21 callers require finite target selection. The verifier
checks 1,249,069 whole-body axis scores and verifies each combined
minimum by complete unmasked comparison and SHA-256. It rejects
327 incorrect destinations and 6,792 single-bit changes across
174 fields. Original display types, method implementations and
whole-library identity remain open.

| Stage | Equal bytes out of 6,792 |
| --- | ---: |
| Original unlinked sections | 6,131 |
| Prior registry | 6,512 |
| Common references only | 6,207 |
| All fields placed | 6,792 |

## Offline replay

The [log](offline.log) records two runs with separate compiler
roots. Use Linux x86-64, Rust 1.95.0, Python 3.14, pyelftools
0.33 and Capstone 5.0.7. These commands recreate the build
without executing captured binaries or probes.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-wave20-format-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w20-format.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-001-node115-wave20-unattributed-b-census
CARGO_TARGET_DIR="$tmp" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$p/harness/Cargo.toml" --profile release \
    --target x86_64-unknown-linux-gnu --offline --locked
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```
