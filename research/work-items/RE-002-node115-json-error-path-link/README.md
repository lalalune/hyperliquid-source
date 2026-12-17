# RE-002 · Serde error paths and decimal output

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [probe](probe/src/main.rs) keeps serde_path_to_error 0.1.17
deserialization, path formatting and serde 1.0.217 decimal output.
The [lock](probe/Cargo.lock) includes serde_json 1.0.120 and
tikv-jemallocator 0.6.0. Existing upstream licenses apply. The
[compiler sections](source-code.bin) and [linked output](linked-code.bin)
cover nine complete FDEs. Three new entries add 184 bytes. Six
earlier entries cover 2,146 bytes. The byte comparison uses no masks.

| ELF start | Method | Equal before | Equal after | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x5c4efe0 | LookForDecimalPoint::write_char | 25 | 25 | 0 |
| 0x5c5ea20 | Track::trigger_impl | 1,435 | 1,512 | 25 |
| 0x5c5f010 | String reference Display | 20 | 23 | 1 |
| 0x5c5f130 | Segment reference Display | 142 | 168 | 7 |
| 0x5c5f1e0 | Segment drop | 33 | 36 | 1 |
| 0x5c5f210 | Segment vector drop | 130 | 136 | 2 |
| 0x5c5f2a0 | RawVec::grow_one | 34 | 38 | 2 |
| 0x5c5f360 | RawVecInner::grow_amortized | 109 | 113 | 1 |
| 0x5c5f3e0 | Path Display | 253 | 279 | 7 |
| Total | | 2,181 | 2,330 | 46 |

## Address evidence

The implementation excludes all nine measured ranges before selecting
addresses. Six compiler witnesses and two earlier linked methods are
outside those intervals and receive no credit. The 250-byte write_str
body identifies the adjacent write_char through a unique vtable pair.
The compiler lengths from trigger_impl to Path Display occur in one
aligned ten-FDE sequence. Two disjoint sections check its internal
ordering, the 249-byte integer formatter and 134-byte finish_grow.
Their eleven and two possible matches respectively are retained in
the [comparison](linked-comparison.json).

The nine relative dispatch labels identify one read-only table and
both adjacent punctuation bytes. Of two bracketed number templates,
one follows the [floating-point diagnostic](../RE-002-node115-json-error-adapters-link/).
A decimal formatting caller identifies the two-byte template.
Formatter and allocator code references follow from independent
methods and their GOT entries, including the
[ordered Value caller](../RE-002-node115-json-ordered-value-link/).
Reference type names are inferred from the compiler unit and call
context. Neither upstream version uniqueness nor complete runtime
behavior is established.

## Earlier partial and controls

For node115-rsc-5c5f2a0 the script also compares the original
[compiler census](../RE-002-node115-sysroot-residual-census/)
and the [partial placement](../RE-002-node115-sysroot-peer-relocations/).
Both are checked only after binding selection. Applying the handler
slot at offset 34 to the original 34/38 match recreates the retained
37/38 partial. The call at offset 5 resolves to 0x5c5f360 and brings
both reconstructions to the same 38/38 bytes. The table above starts
from the original compiler bytes. The partial already included three
of the four corrected bytes.

All 46 individual displaced bindings failed with 50 differing bytes.
All 292 alternatives failed with 685 differing bytes. All nine
shifted windows failed, and all 2,330 single-byte source changes
failed or invalidated relocations. The trigger LSDA comparison
covers 76 bytes.

## Offline replay

Use Rust 1.95.0, Python 3.14, Capstone 5.0.7 and an offline Cargo
cache for the locked dependencies. Run from the repository root.

```sh
set -e
p=research/work-items/RE-002-node115-json-error-path-link
out=$(mktemp -d)
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$out"
python3 -B "$p/rebuild.py" --objects "$out/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) covers two clean build roots.
The captured binary and the generated probe were never executed.

## Concurrent sysroot evidence

The peer replay at 4bd4b87b4 previously required the active row at
0x5c5f2a0 to refer to its partial input. Registration of the complete
38-byte function failed the original-candidate and peer checks. They
now replay the archived intermediate row after checking the final
address, target hash and full unmasked equality. Both historical
inputs remain independently verifiable.
