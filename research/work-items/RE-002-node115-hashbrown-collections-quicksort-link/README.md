# RE-002 · Quicksort callers and the unresolved helper pair

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The 1,719-byte caller at 0x2eef110 has 1,648 equal bytes before
placement. Both local helper sets were empty in the
[earlier search](../RE-002-node115-quicksort-triples-link/).
The separate [sibling replay](../RE-002-node115-quicksort-siblings/)
reached 1,711 equal bytes, leaving the direct helper calls at
field offsets 69 and 370 open.

The [replay](rebuild.py) widens the two symbol families to other
rust-core instantiations registered within the same 2 MiB radius.
It checks each complete helper FDE and its archived source, retaining
all outstanding helper relocations. All seven small-sort sites and
eight median sites enter the product. The nearest pair fails.
One of the 56 assignments matches the full caller.

| Caller field | Destination | Outside evidence |
| ---: | ---: | --- |
| 69 | 0x2eda660 | Wave 4 small_sort_general_with_scratch, 1,227 bytes |
| 370 | 0x2ed0210 | Wave 5 median3_rec, 367 bytes |

The Wave 4 helper has two unresolved call fields at +86 and +97
in the pinned registry. Only the caller gains complete equality.
Neither the helper bytes nor concrete layout identities receive
new credit. This remains a target-selected result.

## Cohort and controls

The verifier regenerates both outputs of the original search
and the full sibling study, including all 149 rejected predictions,
their bytes and mismatch positions. It independently recomputes
common fields and candidate sets with all 373 quicksort bodies
blank. No sibling prediction supplies a missing binding here.

The 221 partial rust-core callers include the new result above
and 220 previously recorded finite matches. Another 152 completed
or reassigned callers are excluded. Fresh compiler sections have
345,758 equal bytes. Placement of the 2,744 common references gives
356,684. The previous registry retained 356,699.

The nearest pair succeeds for 23 callers and fails for 198.
The [comparison](linked-comparison.json) records every ordered
choice set and the digest of the concatenated full bodies in
product order. Each caller has one match over 7,623 trials.
All 3,186 fields resolve and all 358,017 bytes match without masks.
The verifier rejects 4,591 wrong displacements and 358,017 bit flips.

## Offline replay

Use Linux x86-64, Rust 1.95.0, GCC, GNU objdump, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The [log](offline.log)
contains two runs from separate clean builds. No captured binary
or probe is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-collections-quicksort-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/cq.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
earlier=a1b5a7fa6fe3bae28f26d8de5babbd1464e5e7a9
git show "$earlier:research/byte-windows.json" >"$tmp/previous.json"
p=research/work-items/RE-002-node115-collections-monomorph-census/harness
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$tmp" cargo +1.95.0 build -j 3 \
    --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$p/Cargo.toml"
deps="$tmp/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$deps" "$tmp/previous.json"
```
