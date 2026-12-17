# RE-009 · #11359 · Materialize both compact signature trackers through the recovered reducer

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observed layout and projection

This connects the [trackers and reference oracle](../RE-009-node115-hash-signature-tracker-root/README.md)
to the [map traversal evidence](../RE-009-node115-tracker-map-traversal/README.md).
The static checker uses only the traversal verifier's disassembly
path. It joins eight indexed collection visitors to their recorded
stride, value offset, template and FDE hash. For the two quorum
vectors, FDEs 0x5ab9e60 and 0x5aba900 both load length at +16 and
base at +8 and advance by 104.

The 184-byte inputs at +0x3d98 (slot 56) and +0x3e50 (slot 57) have
the same field layouts. The report passes the name, raw HSC words,
heights and their nested vote and signature maps, both quorum maps,
height times, ADU word and optional digest to the recovered Rust
reducer. The three map sizes of 96 bytes per row use their own key
and value offsets. The ring traversal consumes only the two spans in
their native order. It reads no process memory.

The accepted fixture subset requires valid option tags, UTF-8,
unique keys, checked sizes and disjoint nonempty allocation IDs
within a tracker. These checks bound input expansion. In particular,
a borrowed buffer used twice cannot stand for two owned maps.
Nonempty tree maps are outside this increment. An unsupported
nested input leaves the entire tracker missing.

## Independent controls

The test writes literal packed inputs for the existing empty,
populated and populated-without-h cases. For each slot it compares
the complete serialized subtree and its own subtree digest to
`oracle.tsv` from the earlier packet. The populated cases wrap
three rings and poison ignored payloads. Each of nine buffers is
then removed and truncated independently. The test also checks
duplicates, aliases, invalid option tags and oversized lengths.
No signature is generated or verified. The synthetic byte patterns
are data for the raw hash visitor only.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-signature-trackers
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-009-node115-hash-signature-tracker-root/verify.py
python3 -B "$p/check.py"
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
