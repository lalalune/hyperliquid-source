# RE-002 #3929 · Serde sequences and character visitors

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can changing the codegen partition and the surrounding payloads recover the
literal differences in the three same-extent censuses? The [content
probe](../RE-002-node115-deps-wave-content/) uses the repository copies of
Serde and serde_core 1.0.229. Two offline builds at each of 2 and 16 codegen
units yielded the same complete sections and relocation positions. The
original candidate bytes and counts remain in each census and in the
registry history.

| Compatible method | Node starts | Extent each | Other FDEs of that size rejected per body |
| --- | --- | ---: | ---: |
| TaggedContentVisitor::visit_seq | 0x1fb1c20, 0x39534e0 | 247 | 120 |
| ContentDeserializer::deserialize_seq | 0x1fe9c20, 0x1fec460, 0x39686f0, 0x396d650 | 387 | 112 |
| Visitor::visit_char | 0x21d08f0, 0x3b2a920 | 224 | 256 |

Across these eight complete functions the raw count rises from 2,108 to
2,216 of 2,490. All 2,186 bytes outside the 76 ELF relocation fields agree.
Each field still contains the original four compiler zeros. Removing a field,
shortening a body or flipping a bit in any literal position breaks the
comparison. No address was filled into the compiler output.

The 387-byte functions have the same outer bytes in both layouts. At +83
the 16-unit layout alone also reproduces the 400-byte Vec visitor outside
its fields. The 2-unit child is 421 bytes. All four location descriptors
name Serde's `private/de.rs` at line 1532, column 21. Their allocator
references resolve to a 165-byte node body and a six-byte probe helper.
The two tagged readers share the same 20-byte missing-field format at
0x4325c4. The child at +70 has 299 bytes in the node and 292 in the probe.
Both character visitors reference a descriptor with size 32 and alignment
8 and call the same 94-byte error helper at 0x5c54bd0.

The [comparison](comparison.json) keeps the two 165-byte visit_byte_buf
controls at 0x2844a40 and 0x2845760 unregistered by this change. They have
further compatible FDEs and only a mismatched allocator helper to distinguish
them. For all methods the inferred generic payload, original compiler graph,
linkage and crate versions remain open. No helper, data, placement or exact
function credit is assigned.

## Reproduce offline

Run at repository root with Rust 1.95.0. The [log](offline.log) retains the
first doctest failure and the two successful builds with the matching rustdoc.

```sh
set -eu
p=research/work-items/RE-002-node115-serde-content-sequences
s=research/work-items/RE-002-node115-deps-wave-content
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
(cd "$s" && sha256sum --quiet -c MANIFEST.sha256)
d=$(mktemp -d "$PWD/work/sequence.XXXXXX")
export RUSTC="$(rustup which --toolchain 1.95.0 rustc)"
export RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)"
export CARGO_HOME="$d/cache" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=3
for i in one two
do
    UNITS="2 16" bash "$s/build.sh" "$d/$i"
    python3 -B "$p/rebuild.py" "$d/$i"
done
```
