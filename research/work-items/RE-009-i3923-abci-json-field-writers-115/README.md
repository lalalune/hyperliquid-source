# RE-009 #3923 - Match 15 pretty-printing JSON record writers with a serde_json build

Target: Linux x86-64 hl-node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301, component abci.

Question: which source shapes produce the struct writers that #115 inlines into
serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>, keys and all?

## Result

[probe/](probe/) is a Cargo crate built with the serde 1.0.229 and serde_json 1.0.154 sources
vendored in this repository (raw_value and unbounded_depth), thin LTO, 16 codegen units and
overflow checks. [replay.py](replay.py) compares six of its writers with every #115 FDE of the
same length. 15 complete FDEs, 10,375 bytes, equal a compiled writer outside 1,156 bytes of
relocation fields, and 9,298 bytes are equal before any relocation is applied.

| Writer | Keys in order | #115 FDEs | Bytes each |
|---|---|---|---|
| ExchangeOnly | exchange | 0x3c136f0 0x5481690 0x5482640 | 613 |
| Guarded | v, m, b | 0x2d20c50 0x3672b10 0x5a03950 | 669 |
| Guarded2 | v, m, b | 0x2d20ef0 0x3672870 0x5a03bf0 | 669 |
| Tracker | o (skipped when default), t | 0x2bb39d0 0x3692600 0x548df30 | 707 |
| OptsIn | e, er (each skipped when absent) | 0x2bbb580 0x537f290 | 843 |
| Opts | e, er (each skipped when absent) | 0x3695530 | 715 |

Every relocated operand is checked, none is copied from the target:

- Each key string must be the compiled key at the operand's address in .rodata.
- Each panic location must carry the compiled line and column in serde_json/src/ser.rs. All
  15 use 2022:9 and 2032:9 (the indentation add and subtract), and the 14 with an inlined
  serialize_value also use 664:42 (its RawValue arm). The path in #115 is
  /home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs.
- memcpy, panic, panic_const_add_overflow, panic_const_sub_overflow and serde_json Error::syntax
  go through fixed GOT slots, and the RELATIVE relocation of each slot must name the expected
  function.
- Calls into the image (serialize_key, serialize_entry, RawVec reserve, extend_from_slice and
  the value writers) must land on an FDE start, one per compiled callee.

Observed: the three ExchangeOnly copies take the value behind a reference stored in the record
(the writer loads it, then calls the value writer). Guarded keeps m at offset 0, v at 0x10 and
b at 0x30; Guarded2 keeps v at 0, b at 0x20 and m at 0x30, and both write b in place after an
out-of-line serialize_key. Tracker compares o (offset 0x20) with 0 and the 1970-01-01 date
0xf6401a, 0, 0 of a chrono NaiveDateTime. The second optional field of Opts sits at 0x10 and its
absence is a null word at 0x40.

Inferred: the field types in [probe/src/main.rs](probe/src/main.rs) are stand-ins with the
size, layout and inlining behaviour needed to give the same code. They are not the record types
of #115. Tracker is a hand-written serialize that runs the default check once. The derived
skip_serializing_if forms tried, which also run it to count fields, gave other bodies (701, 717,
718, 723 and 787 bytes). The value of er in OptsIn is modelled as a type whose absence check is a
null pointer, because an Option value kept serialize_entry out of line, and it is written by an
out-of-line function that takes the serializer first, as Serializer::collect_seq does.

Unknown: type names, value types and which records these are. LSDAs are not compared. No
acceptance gate changes.

## Registration

All 15 are newly registered by this packet in research/byte-windows/abci-p02.json. 0x3695530 is
on the vendored-crates part list; it is a third copy of the same writer shape as 0x2bbb580 and
0x537f290 with the second entry left out of line.

## Owners (added by the abci lead)

[owners.py](owners.py) follows callers from each writer up to the first registered window that is neither
foundation nor a dependency; [owners.log](owners.log) is its output. The record types are still unknown; the
component follows the first-party struct writer that contains the field.

| Writer | Copies | First first-party caller | Component |
|---|---|---|---|
| ExchangeOnly | 0x3c136f0 0x5481690 0x5482640 | ABCI state writer write_value (direct caller) | abci |
| Guarded | 0x2d20c50 0x3672b10 0x5a03950 | a 2.6 to 2.7 KB Exchange struct writer two levels up (0x3c2f460 ExchangeState, 0x55fc350, 0x2c6c800) | exchange |
| Guarded2 | 0x2d20ef0 0x3672870 0x5a03bf0 | risk OracleTracker 0x2d18b90 / 0x5180740, OracleState 0x38b8ba0 | risk |
| Tracker | 0x2bb39d0 0x3692600 0x548df30 | exchange ExchangeFlagsB 0x27617e0, ExchangeFlagsA 0x54900b0, and 0x3699620 under ExchangeCompact | exchange |
| OptsIn, Opts | 0x2bbb580 0x537f290 0x3695530 | exchange ExchangeFlagsB, ExchangeFlagsA, ExchangeCompact 0x3c2e340 | exchange |

12 of the 15 windows were moved from abci (9 to exchange, 3 to risk). Labels, bytes and matches are unchanged.
Reproduce: `python3 -B research/work-items/RE-009-i3923-abci-json-field-writers-115/owners.py`.

## Reproduce from the repository root

``` bash
p=research/work-items/RE-009-i3923-abci-json-field-writers-115
for d in work/build-a work/build-b; do bash $p/build.sh $d; done
python3 -B $p/replay.py work/build-a work/build-b
python3 -B -m unittest -v tests/test_i3923_json_field_writers_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

The build needs rustc 1.95.0 and no network: every crate comes from a vendor directory under
src/ through the [patch.crates-io] table of probe/Cargo.toml. The tests reject every changed unmasked byte of
each body, a changed key, a changed panic line and a swapped import. Raw output is in
[offline.log](offline.log). No captured code was run.
