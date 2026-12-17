# RE-004 / Issue #3908 — SpotInfo byte-sequence reader

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `f32bca21f7`. The function-owner table from `1183c359e4`
identified this unregistered SpotInfo lead. The [JSON field model](../RE-004-i3908-assets-json-struct-readers-wave2b/src/first.rs)
supplied the starting schema. This experiment uses a real chrono time and
the rmp-serde binary path. No stand-in decoder or placed operand is used.

## Observation and interpretation

The complete FDE at `0x2f88750..0x2f88885` is called at `0x31049b2`.
It checks two cursor words and a count. Exhaustion before the first item
reports length zero. It checks count overflow before reading the first byte
and again before a second byte. Each reader returns a discriminant compared
with 9. The successful first payload occupies 16 bytes. The optional second
payload occupies 12 bytes. No second item selects a default whose date
word is 0xf6401a. Chrono generates that word for its epoch default.

The independently compiled Serde visitor gives 282/309 raw equal bytes
and 281/281 outside seven four-byte object relocations. The remaining 27
differences are retained in records.json. Only this specialization is
credited. There is no masked twin. The second lead at `0x1803f00` has a
415-byte extent and a different error path and remains uncredited.

| Object offset | Target reference | Check |
|---|---|---|
| 38 | 0x6462750 | 31 bytes at 0x7937f0, “struct SpotInfo with 2 elements” |
| 45 | 0x64624d0 | No drop, size 16, alignment 8, 23-byte method at 0x5c4f180 identical |
| 52 | 0x2f7fe90 | Serde invalid length, format at 0x44a7ff |
| 98 | 0x46e0cb0 | First byte, “tuple struct SideMap” through 0x64912d0 |
| 223 | 0x3d4f340 | Second byte, “tuple struct Time” through 0x6479a48 |
| 299 | 0x6473f88 | serde_core/src/de/value.rs line 1096 column 17 |
| 305 | 0x64df520 | GOT resolves to 0x1681da0, addition overflow |

In both linked images the two field readers lead to distinct expected-type
formatters. Swapping the calls changes the labels despite the readers having
the same size. The source and target absolute diagnostic paths differ.
The invalid-length helper uses 82 compiled bytes versus 93 target bytes.
The verifier checks both format strings. It credits no helper, vtable,
transitive reference, unwind metadata or data bytes. Link addresses are
recorded for the local build and may depend on the build environment.
No full-scope gate changes.

## Implementation and evidence

The RR-03 pre-push check rejected registry sources in the initial lockfiles.
The harness pins those exact versions to existing repository vendor directories.
Regeneration used an empty Cargo home, the original target digest and no network.
The adapter has its own matching path patches for standalone Cargo tests.

The independent adapter in `src/node115-assets/spot-info` converts decoded
indices to the existing SpotPairMeta. The separate package keeps Serde out
of the base crate's registry-free dependency graph. It uses the repository's
vendored chrono 0.4.38, serde 1.0.228 and rmp-serde 1.3.0. These versions
are reconstruction choices. The harness uses Rust 1.95.0, edition 2021,
ThinLTO, opt-level 3, overflow checks, 256 adapter codegen units, and
tikv-jemallocator 0.6.0 with stats and profiling.

The matched path is rmp-serde's binary buffer passed to SeqDeserializer.
An unsigned byte cannot deserialize as the nested pair. All 256 single-byte
cases reject in the independent tests. Success and epoch tests use normal
MessagePack arrays, whose distinct reader remains outside this comparison.
No claim is made that the later success branches are reachable from binary
input or that the original source used these names.

- Change types: non-ui
- Proof of change: [records](records.json) and the unmodified 309-byte
  post-ThinLTO object section in body.bin.
- Test results and offline logs: [offline.log](offline.log). Only independent
  tests ran. No captured program was executed.

From the repository root with Python 3 and pyelftools

```sh
p=research/work-items/RE-004-i3908-a-spot-info
python3 "$p/verify.py" --rebuild
cargo +1.95.0 test --offline --locked --manifest-path src/node115-assets/spot-info/Cargo.toml
python3 -m unittest discover -s tests -p test_assets_a_spot_info_115.py -v
python3 tools/byte_window_overlaps.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
