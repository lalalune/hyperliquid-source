# RE-001-i3912-latest-rate-value-writer

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only;
the captured binary was never run. Issue #3912 (action-wire part list p03; the code belongs to abci, see below).

Status: **matches outside relocations** for 1 new window, 0x3671c00..0x3671d36 (310 B, 280 B raw-equal, 9 relocation operands
checked by kind and destination). No gate change.

## Observations (offline.log, census.json)
- 0x3671c00 has one caller, 0x4198cc2 inside the registered rmp-serde `collect_seq` 0x4198940, which walks 48-byte elements and
  is itself called only from the registered abci v/m/b record writer 0x3673480 (RE-001-node115-p06-f64-outline).
- The body writes a two-field struct through `&mut rmp_serde::Serializer<&mut FallibleWriter>`: map or array header of length 2
  (named flag at +0xb), key `t` (0x79c6dc) then a call to the out-of-line newtype writer 0x41a0380 with name `Time` (0x459f78)
  and the value at +8, then key `v` (0x79c6e4) and the out-of-line rmp-serde `serialize_f64` 0x4199450 with the double at +0.
- A derived `Serialize` for `struct Latest { t: Time, v: f64 }` (Time wraps `chrono::NaiveDateTime` with the out-of-line
  `serialize_newtype_struct` helper of the p06 harness) compiles to a 310-B body that `census.py` finds equal to #115 outside the
  relocation fields, with every destination checked (`operands` in census.json).

## Build
`harness/` is the RE-001-node115-p06-f64-outline harness (rustc 1.95.0, thin LTO, 16 codegen units, jemalloc, vendored serde
1.0.229, rmp-serde 1.3.0 with `serialize_f64` held out of line, rmp 0.8.14, chrono 0.4.38) plus the `Latest` type and two
`to_vec`/`to_vec_named` users of `Vec<([u8; 20], Latest)>`. Those users and the `inline(never)` patch are codegen-context
devices, not claims about node source.

## Inferences
- Owner abci: the record is the map value of the abci v/m/b writer 0x3673480, and RE-001-node115-stream-latest registers the
  other `t`/`v` writer 0x5a02460 under abci. RE-001-node115-function-owners lists 0x3671c00 only as `lead` (crate:rmp_serde).
- `Latest` is a stand-in name; the real type name is unknown. The key type of the 48-byte element is not settled here.

## Reproduce
`bash build.sh OUTDIR` then `python3 census.py --verify --rebuild OUTDIR/obj`; `python3 census.py --verify` checks the stored
body against #115 without a build (offline.log).
