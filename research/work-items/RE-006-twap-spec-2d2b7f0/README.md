# RE-006 #3915 — four TwapSpec JSON writers

Orderbook, static Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base def114e978 plus RE-006-twap-duration-391ac90. MIT. No gate request.

## Observations

The unplaced 872-byte derived spec writer in
RE-001-node115-residual-twap-json fails on all four extents. Each of
the following .eh_frame FDEs is reached by direct calls at state+305
and order+396. Coordinates are ELF VAs with exclusive ends.

| State | Order | Spec | Asset call |
| --- | --- | --- | --- |
| 0x2d27b80 | 0x2d2a970 | 0x2d2b7f0..0x2d2ba55 | 0x25b0f10 |
| 0x2d27ed0 | 0x2d2b240 | 0x2d2ba60..0x2d2bcc5 | 0x2590000 |
| 0x38c6fc0 | 0x38c8d00 | 0x38ca280..0x38ca538 | 0x37be790 |
| 0x38c6a20 | 0x38c9dd0 | 0x38ca540..0x38ca7f8 | 0x4504e20 |

Both families conditionally write r and R. In the first pair the asset
field is a single map entry call at +212. In the second pair a key call
at +209 precedes a separate integer call at +276. Both families split
the s key from Side. z, d and sp have separate entry calls with key
lengths 1, 1 and 2. The key references are checked across compiler
units, including case. The inference is the existing generic TwapSpec
layout with two different inlining decisions. A Spot instantiation
suffices for both copies of each shape, so market identity remains open.

## Reproduce

Linux x86-64, Python 3.12, pyelftools 0.33, Capstone 5.0.7, Rust 1.95.0
(59807616e), locked offline release ThinLTO, 16 CGUs and overflow checks.
Run the build in RE-006-twap-json-2d27b80 first to supply the original
harness and lock. From root with fresh work/i75/spec-a and spec-b paths:

```sh
p=research/work-items/RE-006-twap-spec-2d2b7f0
bash "$p/build.sh" >work/spec-build.log 2>&1
python3 -B "$p/spec.py" >work/spec-check.log
cmp "$p/offline.log" work/spec-check.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

spec.rs is appended to scratch copies of the MIT TWAP types and state
projection. The lower copy uses the same map entry adapter for asset.
Retain function addresses to keep borrowed arguments. With ordinary
inlining the two candidates had 635 and 726 bytes and retained extra
calls on the non-map path. Change only the inline hint for Compound's
SerializeStruct::serialize_field in a scratch copy of the repository's
serde_json 1.0.154. The fallback still delegates to that method.
These are experimental compilation choices. No binaries run.
Use --generate for the raw and placed blobs and windows.json, --register
for the existing orderbook shard registrar, then make catalogue and
make verify catalogue-check.

## Comparison and limits

32 pairs of compiler objects agree. Two distinct source sections, four
disjoint target FDEs. 2,245/2,618 raw bytes agree. All 2,618 agree
after applying 100 four-byte ELF RELAs with S - 4 - P. bindings() uses
target-assisted layout, including the asset variants. No final mask.
raw.bin shares offsets with bodies.bin. offline.log has every field,
object difference, helper comparison and frame. CFI matches with CIE
and PC distances recomputed and no padding change or LSDA. Controls
reject each low-bit code mutation, truncation, extension and swapping
the asset destination within each pair.

Check error and panic GOT bindings, unreachable text, and serde_json
Location lines 664 and 2022. Path prefix and length differ in the
scratch build. All direct callees have separate target records. Ten
of twenty distinct direct destinations have helper bodies equal outside
their own compiler slots, ten differ in extent, including the generic
entry adapters and reserve. No helper, data or vtable credit. The
checks leave full ELF placement and transitive behavior open. Next
investigate the sp adapter (5 versus 347 bytes) and its option paths.
