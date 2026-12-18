# RE-005: closed function inventory of the bincode-fork codecs in node 115

- Component: `serialization` (issue #3907, audit #3929). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses. The binary is read as data and never run.
- Question: which functions make up the component, so that `total_function_windows` can be a count and
  not a guess?
- Claim status: the function set is an observation under the rule below. Owners of uncompared functions
  are provisional.

## Rule

A function is a fork codec when it hands its own coder argument (the decoder or encoder pointer it was
given) to another codec, or is handed one in that argument position by a codec. A function that builds the
coder on its own stack and passes it to a codec is an entry point (`encode_to_vec`, `decode_from_slice`, or a
caller with one of those inlined). [closure.py](closure.py) tracks registers and stack slots through every
candidate, follows jump tables and calls through `.got`, and repeats until nothing is added. It starts from
33 scalar, array and varint leaves. Labels, neighbours and caller names take no part.

The inventory is that set plus the 19 functions of the fork codegen unit `0x1607c70..0x1609aaa`, the three
slow varint helpers the set leaves out, and nine registered drop-glue windows.

## Result

| Role | Functions | Bytes |
| --- | ---: | ---: |
| Decoder | 120 | 69,748 |
| Encoder | 148 | 66,691 |
| Entry point | 28 | 23,412 |
| Varint leaf or slow path | 11 | 3,648 |
| Codec whose coder argument was not traced (`0x232d8b0`, `0x2e374e0`) | 2 | 491 |
| Fork error formatting | 19 | 7,575 |
| Drop glue | 9 | 1,050 |
| **Total** | **337** | **172,615** |

Each function has one owner. A registered function keeps its registered owner. An unregistered one counts as
serialization until its record type is named.

| Owner | Functions | Bytes |
| --- | ---: | ---: |
| **serialization** | **193** | **101,965** |
| consensus | 70 | 25,862 |
| transport | 16 | 16,863 |
| node-runtime | 13 | 5,233 |
| Library code | 45 | 22,692 |

Of the 193, 149 are compared (64,294 B: 101 raw-equal, 48 equal outside relocation fields) and 44 are not
(37,671 B). [inventory.tsv](inventory.tsv) lists all 337 with the edge that admitted each one.

## Why the set can be trusted, and where it cannot

- All 100 functions that reference a `z_forks/bincode-fork` panic `Location` are inside. The search does not use
  `Location` data, so this is an independent check.
- The coder argument position never conflicts between two call sites.
- Removing any one seed loses nothing for 27 of the 33. The other six lose themselves and, in two cases,
  functions that reach the fork only through that varint leaf. [offline.log](offline.log) names them.
- Declaring one seed with the wrong argument index produces conflicts and is rejected.
- The search stopped at three library functions, all `core` panic helpers. They are recorded, so later registry
  edits cannot move the set.
- No registered serialization window is outside the inventory (38 exact-copy windows were moved to their owners; see below).
- Not covered: a codec that was inlined completely into a non-codec caller, and a codec with no call to or from
  any other codec and no fork `Location`. Neither kind was searched for.

## Owner corrections

38 windows were credited to serialization as first-party code but hold something else.
[owner_review.py](owner_review.py) checks each one against the target.

| Windows | What they are | Now |
| ---: | --- | --- |
| 13 | `core` `Debug` bodies over primitive and `core` types, compiled in the fork unit | dependency `rust-core` |
| 8 | Copies of `<&str as Debug>::fmt` in other crates, once labelled "masked twin of 0x1609310" | dependency `rust-core` |
| 1 | `0x46dd810`, the `&T` formatting forwarder in front of an action-wire `Display` | dependency `rust-core` |
| 4 | Visitors of `LogFlattenDeserializer` and `LogUnflattenDeserializer`, private types of alloy-primitives 1.7.3 | dependency `vendored-crates` |
| 6 | Visitors of `TransactionSignedWire` and `TransactionWire` | evm |
| 6 | rmp-serde newtype forwarders: Round; BridgeEpoch; FpDecimal, Decibps; Oid, TwapId | consensus; bridge; l1-shared; orderbook |

For 20 of the 22 `core` bodies, other registered `rust-core` windows have the same bytes outside PC-relative
fields. The other two (`Debug` for an array of four `u8` and for a slice of `u32`) are generic `core` code over
primitive types. The owners in the last two rows follow the reviewed windows of the same types. Oid is the least
certain: its visitors are orderbook and four `Deserialize for Oid` windows are action-wire.

`0x16090f0` was labelled `<&std::io::Error as Debug>`. It jumps to `<core::time::Duration as Debug>::fmt`
(`0x16892a0`), and its vtable is the one `DecodeError::InvalidSystemTime` uses for `duration`. The label is fixed.

No body changed, so compared bytes of the whole node are the same. The corrections take 38 windows (4,836 B)
out of first-party serialization.

[RE-001-node115-exact-copy-registration](../RE-001-node115-exact-copy-registration/README.md) places copies by their
own evidence and otherwise keeps the owner of the source window. 38 of its windows carried serialization from the
windows above or from other non-codec bodies, and none is in this inventory; `closure.py` prints them. 13 are exact
copies (five `core` bodies, eight forwarders). 25 are copies with other data: nine have the code of
`<&IntegerType as Debug>` over other name tables, so they are `Debug` for other fieldless enums, and 16 are forwarders
that load other type names. None of them is a serialization function. They are now placed in that packet by its
`own-name` rule (`NAMED` in its `owners.py`): the type name a forwarder loads, the first variant name of the table a
`Debug` copy indexes (h2, std `io::ErrorKind`, the order `Tif`), or the rust-core tag of the source window. Its
`search.py --check` verifies each name against node 115.

## Limits and next step

- The registry splits some types between components: `GossipStatus` encoders are node-runtime and its decoders
  are serialization. This packet does not move them.
- `0x59d5ea0` and `0x2cdc130` decode `BlockParent` (they load that type name; an enum of two variants), whose encoders are consensus. They will
  probably leave the serialization count when they are matched.
- The drop-glue labels use layout stand-ins, so their real types are not established.
- Data tables, vtables and relocations outside the fork unit are not compared here.
- Next: match the 44 uncompared functions, leaves first. Two copies of each decoder family exist
  (`0x2cd....` and `0x582....`), so most types count twice.

## Reproduce

```sh
python3 -B research/work-items/RE-005-node115-serialization-codec-closure/closure.py
python3 -B research/work-items/RE-005-node115-serialization-codec-closure/owner_review.py
python3 -m unittest tests.test_serialization_codec_closure_115
```

Needs Python capstone (checked with 5.0.7). The owner and state columns are a registry snapshot of
2026-12-17; the function set and its counts are recomputed and must match.
