# RE-002 · two JSON readers from the patched vendored-p05 harness (part vendored-crates-p16)

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Question: which row types do the serde_json readers at 0x3f536d0 and 0x3fcae20 read? The answer was found by listing the
registered windows that each target function calls ([offline.log](offline.log)).

## Result

**2 functions, 3,728 bytes, are equal to the target outside relocation fields.** This packet registers one of them:
0x3fcae20, 2,613 bytes (2,392 raw-equal). 0x3f536d0 was registered first by `node115-re010-signature-tracker-json-3f536d0`
(RE-010-node115-signature-tracker-json), so it is listed here as already registered and not credited. The v0 harness
symbol of the registered window is in [names.tsv](names.tsv).

| Start | Bytes | Function | Target callees that name the row |
|---|---:|---|---|
| 0x3f536d0 | 1,115 | `next_element_seed::<PhantomData<(VoteGlobalAction, ValueState<User, Validator, ()>)>>` | 0x4730610 (`VoteGlobalAction` enum reader, RE-010 census), 0x4105ad0 (`ValueState` reader) |
| 0x3fcae20 | 2,613 | `deserialize_seq::<VecDeque<(Time, OracleSnapshot)> SeqVisitor>` | 0x3ff4870 (`OracleSnapshot` struct reader) |

[build.sh](build.sh) builds a copy of the [vendored-p05 harness](../RE-001-node115-vendored-p05-json-access/README.md)
(feature `second`) with these changes ([plan.json](plan.json), [patch.py](patch.py)). The harness itself is not modified.

* `l/src/votes.rs` gets one `use_it::<L1Map<VoteGlobalAction, ValueState<User, Validator, ()>>>`, plus stub `Eq` and `Ord` impls
  so the action can key an `L1Map`.
* `l/src/oracle_hip3.rs` gets the record `OracleSnapshot { pxs2: Vec<OracleKindMap<OraclePx>> }`, copied from the
  [pair-contexts harness](../RE-008-alt-pair-contexts/README.md) (which reads it with MessagePack), and one
  `use_it::<VecDeque<(Time, OracleSnapshot)>>`.

The window is in `research/byte-windows/vendored-crates-p16-p05-patched-readers.json`, component foundation, dependency
vendored-crates (monomorphised serde_json and serde code; the record reader it calls is not part of the window).
No gate changes.

## Observed, inferred, unknown

* Observed: without the changes, the closest `next_element_seed` body to 0x3f536d0 is 992 bytes (mnemonic ratio 0.870).
  There is no `deserialize_seq` body within 20 percent of the length of 0x3fcae20. With the changes, both bodies have the
  target's length and pass the operand checks of the shared JSON census
  ([RE-010 census.py](../RE-010-alt-trading-state-json-decoders/census.py)).
* Inferred: field types that only enter through their layout. These are the 20-byte voter, the 32-byte second key and
  the time key. `User`, `Validator` and `Time` are harness names, and any types of the same layout and derives give the
  same bodies. The real key order of `VoteGlobalAction` is unknown. The row reader never compares keys, so the stub order
  does not enter the compared body. Which node fields hold these collections is not established here.
* Not checked: LSDA contents. Relocation fields are compared by position and kind and are masked. Their values were not
  produced by a link.

## Reproduce

```sh
p=research/work-items/RE-002-node115-vendored-p16-p05-patched-readers
DIRS=$(bash $p/build.sh $(mktemp -d))
python3 -B $p/census.py --verify --rebuild $DIRS
python3 -B -m unittest tests/test_vendored_p16_p05_patched_readers_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```
