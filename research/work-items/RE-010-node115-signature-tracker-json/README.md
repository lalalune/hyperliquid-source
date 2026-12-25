# RE-010 #3914: the JSON readers of RawSignatureTracker that were still open

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Components: l1-shared (6 tracker readers), foundation (8 helpers). All windows carry a dependency tag; none is counted as first-party source.
- Claim status: code comparison, partial. No gate is requested. No captured code was run.

## Question

[raw-signature-tracker-owner](../RE-001-node115-raw-signature-tracker-owner/README.md) counts ten tracker fields, each with a JSON reader in two copies.
[second-rematch](../RE-007-i3920-p05-second-rematch/README.md) could not rebuild five readers of the second copy (0x3f80c30, 0x3f82010, 0x3f83c50, 0x3f84de0, 0x3f86a60). Why?

## Result

14 functions, 44,378 bytes, equal to #115 outside relocation fields (40,655 bytes raw-equal). The six tracker readers:

| Extent | Bytes | Copy | Compiled function | Types that select it |
| --- | ---: | --- | --- | --- |
| 0x1f48870..0x1f497f5 | 3,973 | first | `deserialize_struct` | Noop policy, `()`, global vote, 32-byte and 20-byte voters |
| 0x3f82010..0x3f82fa9 | 3,993 | second | `PhantomData::deserialize` | same |
| 0x3f80c30..0x3f81d30 | 4,352 | second | `PhantomData::deserialize` | quorum weights, Ethereum event, user and amount |
| 0x3f83c50..0x3f84cb0 | 4,192 | second | `PhantomData::deserialize` | unit policy, user nonce, 32-byte hash |
| 0x3f84de0..0x3f85e4f | 4,207 | second | `PhantomData::deserialize` | unit policy, `u64`, `()` |
| 0x3f86a60..0x3f87b5b | 4,347 | second | `PhantomData::deserialize` | quorum weights, `()`, `()`, two 20-byte voters |

The other 8 (19,314 bytes) come out of the same two builds: the readers of `UniqueKeyState` over the global vote (0x405be20)
and of `HashHardQuorum` (0x4006190, 0x4037310), one sequence seed (0x3f536d0),
and a sorted-row iterator, tree appends and vector helpers for the tracker rows. [census.json](census.json) lists them all.
Eleven drops of 217 to 306 bytes (0x34a8150 to 0x3f36c40) that the same builds reproduce were registered first by the rust-core part 6
drop packet and are not claimed here.

The builds also reproduce 0x3fe4f20, 0x4008df0, 0x402b240, 0x40da1f0 and 0x411e5d0. Those are registered by
[json-second-band-b](../RE-001-node115-foundation-p07-json-second-band-b/README.md) and are not claimed here.

## Observed

* The five readers do not lie among the `deserialize_struct` bodies (0x3fd6200 onwards) but at 0x3f80c30..0x3f87b5b, between the
  `VariantAccess::variant_seed` and `VariantAccess::tuple_variant` bodies. The node's functions follow symbol order there, and that is the
  place of `<core::marker::PhantomData<T> as DeserializeSeed>::deserialize`, for example the registered 0x3f85e50 and 0x3f868e0.
* They are three bytes shorter than the `deserialize_struct` body of the same types: no `mov rax, rbx` before the return. 0x3f84de0 and
  0x3fe4f20 differ in that instruction and in the position of one `movabs` only.
* So the whole reader was inlined into the seed. That needs the newtype's `deserialize`, the record's `deserialize` and serde_json's
  `deserialize_struct` in one codegen unit. In the first copy (0x1f48870), and for the two readers behind another newtype
  (0x3fe4f20, 0x40f88e0), this did not happen.

## Implementation

[harness/src/main.rs](harness/src/main.rs) is a small driver over the MIT types of the
[p05 JSON harness](../RE-001-node115-vendored-p05-json-access/README.md): one record owns the bridge, staking, global vote and hash trackers.

* Default build: the trackers use the derived readers of p05. This gives the first copy.
* Feature `second`: [tracker.rs](harness/src/tracker.rs) writes out the reader that serde derives for the two records, with `#[inline]` on their two
  `deserialize` functions. Two users of the `io::Error` drop and one consumer per large map keep the drops out of line as in the second copy.

These are build devices for the codegen context, not claims about the node's source. The node may reach the same unit split with derived code.
The global vote gets an ordering by an opaque rank, because p05's vote enum has none; only its layout and drop matter in the compared functions.

## Checks

[census.py](census.py) runs the shared [state decoder census](../RE-008-alt-state-decoders/README.md) on both builds: equal length to a complete FDE,
equal bytes outside PC32, PLT32 and GOTPCREL fields (all four bytes, addend -4), called functions are FDE starts, jump table arms,
strings and constants equal, relocated data points into relocated data. A flipped bit outside the fields fails.

One level down, 17 distinct direct callees of every tracker reader are themselves equal between build and target
(string reader, policy reader, drops of the exact row types, error helpers). Two differ in each: `Deserializer::peek_error`
(102 bytes in the node, 207 here) and the `L1Map` reader (about 1.8 KB against 2.3 to 2.9 KB). They are not claimed here.

Negative controls, from the development builds with the same source otherwise:

| Change | Effect on the five seed readers |
| --- | --- |
| derived newtype and record (p05 types) | `deserialize_struct` bodies, each 3 bytes longer |
| one codegen unit for the driver | seed bodies of 4,022 and 4,115 bytes, helpers inlined |
| derived `field_identifier` enum for the key | 4,341 bytes instead of 4,207, `next_key` inlined |
| `let ... else` with one shared `expected` in `visit_seq` | one instruction differs (`mov [rsp+0x108], rax` for `mov r15, rax`), 5 bytes longer |
| no consumer for the nested maps | 4,118 bytes instead of 4,210 for 0x3fe4f20 |

## Not shown

* Type names other than `RawSignatureTracker` (its `expecting` text is in the target) are the harness's. Bodies select layouts, not names:
  the `()` and signature payloads of one tracker compile to the same text, so 0x3f84de0 and 0x3fe4f20 could be swapped.
* The tie of a reader to a state field rests on the owner packet and on the direct callers, not on this comparison:
  0x40b5b20 calls 0x3f80c30, 0x3f83c50, 0x3f84de0 and 0x3fe4f20; 0x4050b60 calls 0x3f86a60; 0x3efb050 calls 0x3f82010; 0x1d7f620 calls 0x1f48870.
* Unwind tables, field values after linking, whole-ELF equality.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3 with capstone and pyelftools, crates from the repository's vendored copies.

```sh
p=research/work-items/RE-010-node115-signature-tracker-json
(cd $p && sha256sum --quiet -c MANIFEST.sha256)
d=$PWD/work/signature-tracker-json; bash $p/build.sh $d
python3 -B $p/census.py --verify --rebuild $d | diff - $p/offline.log
```
