# RE-012 #3921 · Subaccount response cleanup on node #115

Component `info-api`. Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `b4817022ae0737c414368847ad8a44fc441a6828` plus the
[query cleanup reader](../RE-012-info-query-cleanup-115/census.py).
Static only. Can a single Rust layout reproduce both subaccount result
destructors' previously unmatched callees and their common spot cleanup?

## Observations

All extents are complete, exclusive-end ELF virtual address ranges.
[The result packet](../RE-012-info-result-unwind-115/) associates the callers
with their queries. The census decodes the calls independently, including
the exceptional edges and both peers per query.

| Function | Bytes | Equal before placement | Fields | Selected incoming edges |
|---|---:|---:|---:|---|
| 0x230f360..0x230f401 | 161 | 149 | 4 | 0x232912f |
| 0x230f6b0..0x230f765 | 181 | 151 | 9 | 0x29e6160, 0x29e61cf |
| 0x2329000..0x2329147 | 327 | 307 | 5 | 0x2313697, 0x29e5fcf |
| 0x2314660..0x231495c | 764 | 711 | 14 | 0x2329052, 0x230f3fc, 0x230f723, 0x230f752 |

Both rows free the buffer at +168 if its capacity is nonzero. Cleanup
then uses the payload at +192 before processing the leading 168 bytes.
The 344-byte row walks 144-byte positions. Its outer loop advances
before the call at 0x2329052. On unwind the pad at +0x116 drops the
remaining rows via 0x230f360. The 272-byte row instead negates the
word at +192. Overflow selects 0x2475070 on +200, otherwise 0x24ff480
receives +192. The latter path releases capacity times 136 bytes when
capacity is nonzero, including at the +0x78 landing pad. The tree pad at
+0x9c joins the common exceptional cleanup without that release.

The shared routine processes two vectors with 128- and 40-byte elements
then three optional maps starting at +64, +96 and +128. Its exception
path calls 0x22fdcc0 for remaining maps. This comparison builds on
[staged construction](../RE-012-i3921-info-api-ownership-subaccount-unwind/)
and [spot cleanup](../RE-012-i3921-info-api-ownership-spot-state-drop/).

## Inference and comparison

The MIT probe models the payload as a name and either a position vector
or a tree/deque of string and state pairs. UnsafeCell suppresses a layout
niche and lets the declared drop order differ from address order. This
does not establish interior mutability, field types, nominal key types or
the meaning of the non-owning bytes. The earlier opaque models gave
282 versus 181 bytes and 238 versus 327 bytes for the grouped row and
initialized loop respectively.

Two clean builds reproduce [census.json](census.json) and [bodies.bin](bodies.bin).
The four compiler sections agree at 1,318/1,433 bytes before placement.
Only PLT32 and GOTPCREL fields differ. The verifier assigns each symbol
its target-informed VA or slot, using S + A − P with A = −4. It resolves
ThinLTO local copies by the base symbol. All 1,433 bytes agree after
placement with no masks. Every comparison rejects a +1 boundary shift,
a bit change at each byte, and a +1 change to each destination. Linked
CFI programs agree ignoring trailing zero padding and LSDA headers through
the call-site tables agree exactly.

Four additional complete matches receive no credit here. The constructor
and vector cleanup helpers 0x2e021a0 and 0x2313690 already have registry
entries, including an unrelated unmatched candidate at 0x2313690.
0x2475070 and 0x24ff480 are collection helpers. The compiler's 187-byte
map helper differs from 0x22fdcc0 at 141 bytes after placement. The target
uses JAE immediately after JO to skip zero, while the model tests zero
after the absent niche. The two iterator callees also remain open in this
build. At 0x24465c0 there are 766 differences outside compiler relocation
fields and at 0x2446210 the compiler emits 958 versus 938 bytes. No
iterator, map or duplicate compiler copy is registered. No vtable is
needed for these four comparisons. Allocator and panic internals, CIEs,
LSDA actions, integrated linkage and whole-component identity remain open.
No gate requested. Next isolate the map's zero test across codegen units.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33, Rust 1.95.0 and locked offline dependencies.
Use fresh build directories. Neither executable is run. [Comparison log](offline.log).

```sh
p=research/work-items/RE-012-info-subaccount-cleanup-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/s4a work/s4b; do
  CARGO_TARGET_DIR="$PWD/$d" cargo +1.95.0 rustc --manifest-path "$p/Cargo.toml" -j 5 --locked --release --offline -- -C save-temps
  python3 -B "$p/census.py" "$d"
done
python3 -B -m unittest tests.test_register_census_delta tests.test_info_api_query_map_115
make verify catalogue-check
```
