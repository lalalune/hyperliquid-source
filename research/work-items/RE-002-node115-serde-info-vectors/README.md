# RE-002 · #3929 · JSON response vectors

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Registry replay base `53e331988e8d25996765dfb62ea4a65989809ac9`.

[Same-extent Wave 2](../RE-002-i3929-harness-same-extent-wave2/)
assigned two compiler candidates to five vector serializers. Their row
strides differ from the actual machine code. The [typed probe](typed.rs)
produces five complete independent STT_FUNC sections for these FDEs.

| Index | FDE VA | Caller key | First and later row | Stride | Old raw | New raw | Outside RELA |
| ---: | --- | --- | --- | ---: | ---: | ---: | ---: |
| 475 | 0x2ebdc50 | openOrders and children | 0x2f15790 | 168 | 587 | 613/654 | 602/602 |
| 476 | 0x2ec1280 | states | 0x2f05f60 | 216 | 587 | 613/654 | 602/602 |
| 478 | 0x2ec4b50 | tokens | 0x2f18c00 | 168 | 587 | 613/654 | 602/602 |
| 480 | 0x2ec8ab0 | assetPositions | 0x2ee20a0 | 144 | 590 | 613/654 | 602/602 |
| 481 | 0x2eca1c0 | assetCtxs | 0x2ed7ce0 | 120 | 602 | 609/648 | 596/596 |

The result is 3,061/3,264 matching bytes directly, up from 2,953. The
3,004/3,004 comparison outside compiler fields qualifies all five.
[bodies.bin](bodies.bin) contains unchanged compiler output. All 65
four-byte relocation operands remain unresolved. No raw exact functions,
additional helper credit or full-build gate changes. Preserve each prior
negative and its original window ID.

## Evidence for distinguishing the entry points

The verifier compares compiler symbol references with independently
decoded target calls, including all ten first and subsequent row calls
and the recursive children edge. [Comparison data](comparison.json) keep
all 44 complete 654-byte FDE scores and all 69 complete 648-byte scores
for their respective candidates. The compiler methods producing the two
identical order and token bodies have different section indices, incoming
references and row symbols in the same build.

* 0x2f13180+238 and 0x2f15790+476 call 0x2ebdc50 using openOrders and
  children. The latter is recursive. The vector calls the 842-byte order
  serializer at 0x2f15790 twice. 0x2f190f0+117 instead calls 0x2ec4b50
  for tokens, which calls the 629-byte [SpotToken](../RE-015-node115-spot-meta-response/)
  serializer at 0x2f18c00 twice. Both directions of substitution fail.
* Two additional 654-byte matches at 0x5083480 and 0x509a850 call
  0x5196bc0 and 0x51ccb60. Another position-shaped match at 0x50749d0
  calls 0x4d537e0. They all use 0x50a3510 and 0x5963a10 for escaping
  and allocation. The observed serializers in this group use 0x2ecabd0
  and 0x2ef3770. The extra copies are uncredited.
* The 281-byte deployment caller 0x2f05e40 writes states then gasAuction.
  The 809-byte WebData2 writer calls 0x2f15fc0, which passes assetCtxs
  and tails into the context vector. The 408-byte clearinghouse writer
  calls 0x2f15e40 for assetPositions. Its row at 0x2ee20a0 loads a
  descriptor at 0x64612a0 for FAssetPosition (14 bytes at 0x642359) and
  oneWay (6 bytes at 0x642367). The old AssetPosition projection gives
  identical 284-byte code but the first name has length 13. The position
  wrapper transfers via 0x2ec9e60 to [0x2f06b30](../RE-012-position-integer-115/position-json/).
* Nine historical writer bodies are reproduced from the original
  [Wave 2](../RE-001-node115-first-party-serialize-wave2-census/),
  [Wave 3](../RE-001-node115-first-party-serialize-wave3-census/) and
  [Wave 4](../RE-001-node115-first-party-serialize-wave4-census/) comparisons.
  Three partials from [the API serializers](../RE-011-i3921-info-api-json-serializers-wave2-115/)
  and [WebData2](../RE-011-i3921-info-api-web-data2-wave3-115/) replay
  independently. No previously placed bytes are used in the compiler output.
  The harness uses those two public MIT source packets and substitutes
  concrete vector elements in the web projection.

## Controls and bounds

A build with different keys openOrderx and tokenx has identical caller
code. The two rodata tests reject it. Allowing the exercise function to
inline produces additional codegen-unit specializations. Its qualifying
654-byte order entry references the wrong 819-byte row writer even though
a separate 842-byte body is present. The measured build has a single
definition for each of the 26 compared roles. The verifier rejects every
literal flip, each omitted relocation and ten shifted starts. All 65
target operand changes pass the literal comparison but change the
decoded address.

The probe links the Wave 13 dependency objects to Serde 1.0.229 and
serde_json 1.0.154. The decimal lock selects itoa 1.0.11, which emits a
434-byte standalone serialize_u64 matching all literals at 0x2ee1ee0.
The original lock selects 1.0.19. It also reproduces the five measured
entries, and the same standalone symbol is absent. This comparison
does not uniquely pin itoa in the node.

Checks cover 65 exact source-to-target edges and 96 literals. The
report lists 321 native references. Other projected fields, internal
numeric encodings, unrelated leaf types, compiler paths and the original
package graph remain inferred or unverified. No caller or row ownership
changes are needed. No claim is made about complete response semantics.

## Offline replay

The [offline log](offline.log) compares all 88 pairs of captured objects.
The custom linker hook saves compiler output without linking an
executable. The target and projection do not execute. Original crate
licenses apply.
```bash
set -eu
p=research/work-items/RE-002-node115-serde-info-vectors
w=research/work-items/RE-002-node115-rmp-serde-json-monomorph-census/harness
d="$(mktemp -d)"
mkdir "$d/decimal"
cp -r "$w"/{Cargo.toml,bin_rj,lib_rj} "$d/decimal/"
cp "$p/itoa11.lock" "$d/decimal/Cargo.lock"
t=x86_64-unknown-linux-gnu
for i in 1 2; do
    CARGO_TARGET_DIR="$d/wave$i" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
        --release --offline --locked --target "$t" --manifest-path "$w/Cargo.toml"
    CARGO_TARGET_DIR="$d/dep$i" cargo +1.95.0 build --release --offline --locked \
        --target "$t" -p hl_node115_rmp_json_lib --manifest-path "$d/decimal/Cargo.toml"
    python3 -B "$p/build.py" --wave-release "$d/wave$i/$t/release" \
        --decimal-release "$d/dep$i/$t/release" --out "$d/clean$i"
    python3 -B "$p/rebuild.py" --objects "$d/clean$i"
done
for variant in split current decimal wrong; do
    diff -rq "$d/clean1/$variant/objects" "$d/clean2/$variant/objects"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
