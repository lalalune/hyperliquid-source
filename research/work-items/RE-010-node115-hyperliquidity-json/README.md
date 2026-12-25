# RE-010 #3914: the JSON readers of the Hyperliquidity record

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: l1-shared, dependency tag vendored-crates (serde_json's record reader around a derived visitor). Not counted as first-party source.
- Claim status: code comparison, partial. No gate is requested. No captured code was run.

## Result

| Extent | Bytes | Raw-equal | Fields | Copy | Direct callers |
| --- | ---: | ---: | ---: | --- | --- |
| 0x1eeb790..0x1eecc89 | 5,369 | 5,027 | 91 | first | 0x1d72b80 (`SeqAccess::next_element`), 0x1d7f620 |
| 0x402f2f0..0x4030809 | 5,401 | 5,045 | 92 | second | 0x3eeee40 (`SeqAccess::next_element`), 0x3efb050 |

Both are equal to the build outside relocation fields. No other function of the node has either length.

## Observed in the target

* The error text is `struct Hyperliquidity with 2 elements`. The key comparison holds a 13-byte name, `spot_to_range`, and a 25-byte name,
  `ensure_order_bucket_guard`; every other key is skipped.
* The first field is read by the 64-row map reader (0x2d88950) and has no default. The second is read by 0x1f906c0 (`struct BucketGuard with 2 elements`).
* When the second field is absent the reader calls 0x1567990 on the 12-byte date at 0x464984 (first bytes `1b60f600`, midnight of 1971-01-01), divides the
  result by 3,000 and stores 3,000 beside it: the current bucket at a three second interval.
* Dropping the map frees rows of 40 bytes, an 8-byte key and a 32-byte optional value that owns a vector of 24-byte items aligned to 8.

## Implementation

[harness/src/main.rs](harness/src/main.rs) declares the record with serde's derive over the MIT map and quantity types of the
[p05 JSON harness](../RE-001-node115-vendored-p05-json-access/README.md). [harness/clock](harness/clock/src/lib.rs) is a date type in a crate of its own,
because the node calls the conversion through the GOT. The feature `second` adds two users of the `io::Error` drop, which keeps that drop
out of line as in the node's second reader copy. A consumer of the large map sits in a module of its own. These two are build devices
for the codegen context, not claims about the node's source.

## Checks

[census.py](census.py) runs the shared [state decoder census](../RE-008-alt-state-decoders/README.md): equal length to a complete FDE, equal bytes outside
PC32, PLT32 and GOTPCREL fields (four bytes, addend -4), called functions are FDE starts, strings and constants equal, relocated data
points into relocated data. A flipped bit outside the fields fails.

One level down, 13 distinct direct callees are equal between build and target. Three differ and are not claimed: `peek_error` (102 bytes in the node,
207 here), the map reader (1,809 and 1,803 against 2,522) and the tree iterator `dying_next` (938 against 958). `unix_millis` is reached
through the GOT and only its being a function start is checked.

Negative controls, lengths of the reader for the first and second build:

| Change | First (5,369) | Second (5,401) |
| --- | ---: | ---: |
| bucket guard as a plain record instead of a newtype around one | 5,284 | 5,256 |
| no map consumer | 5,327 | not built |
| map consumer in the root module | 5,327 | 5,359 |

The first row shows that the guard is a newtype around the record named in the error text, as in the node's other bucket guard readers.

## Not shown

* The names inside the row value (`order_sz`, `points`, `o`, `p`) come from the [record decoder packet](../RE-002-node115-serde-family-b/README.md). These two
  bodies only fix the row layout above.
* The map reader, unwind tables, field values after linking, whole-ELF equality.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3 with pyelftools, crates from the repository's vendored copies.

```sh
p=research/work-items/RE-010-node115-hyperliquidity-json
(cd $p && sha256sum --quiet -c MANIFEST.sha256)
d=$PWD/work/hyperliquidity-json; bash $p/build.sh $d
python3 -B $p/census.py --verify --rebuild $d | diff - $p/offline.log
```
