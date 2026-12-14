# RE-002 · JSON numbers and itoa

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reuse the [ordered serde_json 1.0.154 probe](../RE-002-node115-json-ordered-value-link/)
with the single Cargo.lock substitution of itoa 1.0.11 for 1.0.19.
The [earlier itoa evidence](../RE-002-node115-itoa-link/) suggested
this version. The pinned crate SHA-256 is
`49f1f14873335454500d59611f1cf4a4b0f786f9ac11f4312a78e4cf2566695b`.
The resulting lock SHA-256 is
`1241ce1ab41d8e095df8498f8afb6a7b2aa704e3a5fce84470e6bb4e2cdd0e6b`.
Existing Rust and crate licenses remain in effect.

The two Number methods that were [partial witnesses](../RE-002-node115-json-value-display-link/)
with 1,203-byte compiler bodies now have the two 1,126-byte bodies.
Both call the signed and unsigned itoa writers directly. The unsigned
writer was a witness in the previous itoa work. All three FDEs are
new registry ranges. Compare [compiler sections](source-code.bin) and
[linked code](linked-code.bin) without masks or placement trials.
The [report](linked-comparison.json) retains both Number aliases.

| ELF start | Function | Equal before | Equal after | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x5c57ad0 | itoa u64 writer | 298 | 322 | 7 |
| 0x5c57e80 | Number serializer for pretty output | 1,042 | 1,126 | 23 |
| 0x5c582f0 | Number serializer for compact output | 1,041 | 1,126 | 23 |
| Total | | 2,381 | 2,574 | 53 |

## Independent placement

* Exclude all three measurements before collecting eight disjoint
  witnesses. Work backwards from the unique visit_map through
  two 1,126-byte FDEs. A reserve method calls the preceding
  finish_grow. Two 100-byte helpers separate that pair from
  the 322-byte writer. The 366-byte signed writer precedes it.
* Build all 32 relative dispatch entries for the two Number methods
  at the inferred addresses. Of 34 complete decimal tables, only one
  has these 128 immediately preceding bytes. The separate token
  deserializer selected by visit_map locates a read.rs Location.
  The preceding Location contains itoa/src/lib.rs at 224:1.
  Source and target path lengths are 86 and 53. The signed writer
  confirms both placements independently of their initial selection.
  Its panic slots supply the overflow calls.
* Display calls both Number specializations. The separate pretty
  and compact Value serializers confirm each edge, distinguishing
  the identical compiler inputs. They also identify the shared
  null literal, io::Error drop and formatter error handling.
  JsonUnexpected supplies the zmij slot.
* Apply 25 PC32, 16 GOTPCREL and 12 PLT32 relocations. Eight-byte
  binding shifts cause 54 differences. All 1,062 alternative
  assignments fail with 3,070 differences. Every single-bit
  corruption at each compiler offset changes the comparison or
  fails source validation. Each one-byte body shift fails.

## Offline replay

Run from the repository root with Rust 1.95.0, Python 3.14, Capstone 5.0.7
and an offline Cargo cache for the ordered lock and itoa 1.0.11.

```sh
set -e
p=research/work-items/RE-002-node115-json-number-itoa-link
out=$(mktemp -d)
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$out"
python3 -B "$p/rebuild.py" --objects "$out/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [comparison log](offline.log) covers two separate build directories.
No captured executable or probe was run. The exact original graph, other
methods, data layout and full exception behavior remain open.
