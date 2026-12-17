# RE-002 · Callers on both sides of the Wave 20 JSON functions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can two other callers select the same copy of a helper or constant
without using the measured function's relocation fields? The
[earlier study](../RE-002-node115-serde-json-shared-link/) kept the
nearest references as trials. This follow-up makes a more restrictive
prediction for all 1,278 compiler functions in that study. Neither the
old trials nor their agreement with the target drive the selection.

## Observations and method

* The existing census supplies each start, FDE end, source role and
  unlinked body digest. It has 160 distinct compiler bodies and 7,934
  relocation fields. 181 starts overlap the earlier Wave 20 JSON census.
  These retain their earlier IDs. The [release study](../RE-002-node115-serde-json-release-sites/)
  describes the limits of the 1.0.154 probe and the four releases with
  matching source positions. The prior reader location mapping is checked
  separately against the descriptors for read.rs line 570, column 9.
* For placement, [rebuild.py](rebuild.py) clears every measured interval
  in the text section's data and backing stream. It also removes these
  starts from helper and GOT searches. A single matching operand can
  come from the import map, GOT or a unique literal. A matched callee
  shape supplies an address candidate only. No callee gets byte credit.
* For repeated operands, enumerate outside references in address order.
  Decode from the enclosing FDE start with Capstone. Require a five-byte
  direct call or jump, or a seven-byte RIP-relative LEA at the reported
  address. The last valid instruction below the measured start and the
  first above it must reference the same address. For the unreachable
  message, both previous LEAs must also name the same compiler literal
  and immediately precede the two source location LEAs. The two witnesses
  lie in separate unmeasured functions. Locality remains an inference.
* Form every PC-relative displacement as S + A − P. Hash all proposed
  bodies in start order with each start (u64), length and count of gaps
  (u32 each), little endian. Only then restore the original .text section
  for comparison. Each accepted field fails a separate +8 control.
  The expected complete results have 55 unique bindings and 302 bindings
  from agreement between the two outside callers.

## Raw comparison

[All 42 complete predictions](predictions.json) and their [bytes](predictions.bin)
include the six failures at 0x25bc110, 0x2ec4900, 0x2ec7750, 0x507d670,
0x5098b20 and 0x509b5b0. No operand is retried after comparison.

| Outcome | Functions | Bytes | Equal before | Equal after | Accepted fields |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Exact](linked-comparison.json) | 36 | 16,327 | 15,043 | 16,327 | 357 |
| [Partial](partial-comparison.json) | 1,196 | 261,698 | 234,316 | 253,710 | 5,324 |
| Untouched | 46 | 5,183 | 4,896 | 4,896 | 0 |

The [registered bytes](linked-code.bin) are the original complete
predictions for ten Wave A and 26 Wave B IDs. Shifting the 357 fields
produces 365 byte differences. The [partial archive](partial-code.bin)
retains original compiler bytes in gaps, including the 15 rejected
fields. Their predictions remain in the report. The partial and
untouched groups have 2,253 unresolved fields between them. Synthetic
keys and payload functions, shared data, helper bodies and original
build identity remain open. No partial range is upgraded.

## Reproduction

The existing Wave 20 verifier stopped at “registered Wave-20 windows
differ from the merge plan” for the JSON and IndexMap swap placements.
Its fixed list could not reproduce either addition. The plan now
checks both archive and report digests and replays only these complete
rows. Its original overlap, extent and restoration checks still apply.

Two independent Rust 1.95.0 output roots produced identical reports and
archives, recorded in [offline.log](offline.log). Use Python 3.14,
pyelftools 0.33, Capstone 5.0.7 and the cached serde_json 1.0.140 and
1.0.154 archives. Repeat with a fresh build directory. Only static parsing
and compilation are needed.

```sh
set -e
packet=research/work-items/RE-002-node115-serde-json-callers-link
source=research/work-items/RE-005-node115-wave20-serde-json-b-census
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
target=x86_64-unknown-linux-gnu
git show a205a599e1880e5efa496af2209dd2cd450ad490:research/byte-windows.json > "$tmp/registry.json"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j1 --offline --locked --release \
  --target "$target" --target-dir "$tmp/build" --manifest-path "$source/harness/Cargo.toml"
python3 -B "$packet/rebuild.py" "$tmp/build/$target/release/deps" "$tmp/registry.json"
python3 -B research/work-items/RE-001-node115-wave20-consolidation/consolidate.py --verify
```
