# RE-001 #3929 · Partial: JSON readers of vendored-crates part 5

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: which of the 215 functions (427,716 bytes) in [scope.tsv](scope.tsv) follow from
serde 1.0.229, serde_json 1.0.154 and the record types already recovered in other packets?

## Result

**85 functions, 53,769 bytes match** (48,668 bytes raw-equal), from 47 compiled bodies. The rest of the list is open.
The functions are in [census.json](census.json), the compiled bodies in [bodies.bin](bodies.bin).

## What made them match

* `SeqAccess::next_element::<T>` stays a separate function when `T` is read by the reader of its real parent. In a first
  build that read the records only from lists, pairs and maps, LLVM inlined it. The harness therefore also
  reads one nested record, `Parts` in [access.rs](harness/l/src/access.rs), that holds each record.
* The target inlines `BTreeMap::drop` of an `L1Map` into readers such as `TwapTracker`, `Half` and `UniqueKeyState`, and
  calls a separate `IntoIter::drop`. The harness gives the same code once something else also iterates these maps
  by value. Feature `walk` adds that use for every map. Which #115 function does so is not established.
* `UsdcNtlScaleSerde` has two elements: a float and an unsigned integer.
* `OrderCore.sz` (key `S` or `sz`) is an optional size. The target initialises its slot to tag 2, "not read", and
  reads it with `Option<T>::deserialize`. The earlier harnesses declared a plain size with a default.
  With the option, the 184-byte record and the functions that move it match. The
  `OrderCore` reader itself (0x1eb2650, 7,590 bytes) is still 2 bytes longer in the harness and is not registered.
* Twenty-four `next_element::<T>` functions in 0x1d6de70-0x1d72f35 and 0x3eecc60-0x3ef154e (census operands `function: 2`)
  match with stand-in element types from [seqel.rs](harness/l/src/seqel.rs). A stand-in fixes only the size and niche of
  the element: an optional string followed by padding, so the element keeps one capacity niche value of its own
  (0x30, 0x48, 0x78 and 0x130 bytes); a two-valued eight-byte tag followed by padding (0x58, 0xf8, 0x150 and 0xbb8 bytes);
  an optional float; an optional such record; a word followed by a three-valued byte. The real element types and their
  readers are not identified; the census symbols name stand-ins.
* The stand-ins derive their readers: hand-written readers with `#[inline(never)]` kept default visibility and were called
  through the GOT, where the target calls directly. LLVM inlined `next_element` for the first six fields of `Holder` and kept
  it outlined for later fields, so `Holder2` puts those six element types after forty other fields.
* Not reproduced: 0x1d6e660 and 0x3eed650, an eight-byte float element read by a separate one-element sequence reader.
  Elements `F(f64, ())` and `(f64,)` were inlined into their parent.
* Four `MapAccess::next_key` functions read field keys: 0x1d6dab0 and 0x3eebef0 for `Trigger` (`m`/`isMarket`, `p`/`triggerPx`,
  `t`/`tpsl`), 0x1d6d330 and 0x3eec280 for `HashHardQuorum` (`h`/`l1_hash`, `a`/`hot_user_to_signature`,
  `b`/`hard_voter_to_signature`). The long names are the aliases compared in the target code. The earlier harness spelled the
  `Trigger` aliases `is_market` and `trigger_px` and had no `HashHardQuorum` aliases.
* 0x1d777b0 and 0x3ef2f50 are `Deserializer::deserialize_number` with serde's `NonZeroI64` visitor: a negative or positive
  integer is accepted, zero and integers above `i64::MAX` are rejected as `Unsigned`, floats as `Float`. The harness reads
  `NonZeroI64` as a list element, a map key and a pair element ([seqel.rs](harness/l/src/seqel.rs)); which #115 record holds it is not established.
* Three `deserialize_seq::<VecVisitor<T>>` functions, 0x1e2a580, 0x1e37e00 and 0x1e3d700 (647 bytes each), match with the
  stand-in elements of [vecseq.rs](harness/l/src/vecseq.rs): 0x148- and 0x160-byte records that start with sixteen plain bytes
  and an enum owning heap data, and a 0x510-byte record with two such enums. A stand-in fixes only the element size and
  which part needs drop glue; the real element types are not identified. Each reader has a second caller in the harness
  (tuple element and map value, or two holders), since a lone caller inlines it. Not reproduced: 0x1e37200 (652 bytes),
  0x1e2ebc0 (822), 0x1e2d9a0 and 0x1e36c10 (914).
* 0x1de2800 (945 bytes), `SeqAccess::next_element_seed` of a `(Time, Vec<_>)` row, matches once the harness reads
  `L1Map<Time, Vec<Lead<Tail1>>>` in two holders ([vecseq.rs](harness/l/src/vecseq.rs)). In #115 its only caller is the
  `delayed_actions` map reader 0x2806dd0 of `ActionDelayer`; it calls the `Time` reader 0x1e3e040 and the 0x148-byte
  element `Vec` reader 0x1e3d700 above. The element type of `delayed_actions` is still a stand-in. Added 2026-12-23;
  the 84 earlier windows verify unchanged against this build (offline.log).

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside relocation fields for every registered function. Called
  functions are unwind-table starts. Strings, constants, jump tables and relocated data are compared.
* Inferred: the record types. They come from the packets named below. `Parts`, its field names and its field order are ours.
* The compiler shares one body between readers with equal layout, so a symbol in the census does not name the record.
* Not checked: that each called function is the matching reader of the named record, LSDA contents, vtable entries.
* Relocation fields are masked. Their values were not produced by a link. No gate changes.

## Sources

The harness extends [the JSON trackers packet](../RE-010-alt-trading-state-json-trackers-and-value/README.md) with the modules
of [the spot packet](../RE-008-alt-spot-evm-outcome/README.md). All crates are vendored in this repository.
The comparison code is imported from [the trading-state packet](../RE-010-alt-trading-state-json-decoders/README.md).

## Reproduce

```sh
p=research/work-items/RE-001-node115-vendored-p05-json-access
d=$(mktemp -d); bash $p/build.sh $d
python3 -B $p/census.py --verify --rebuild $d/release/deps
python3 -B -m unittest tests/test_vendored_p05_json_access_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) holds the output of these commands. No captured code was run.
