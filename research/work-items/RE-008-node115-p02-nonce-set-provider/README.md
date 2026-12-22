# RE-008 · rmp_serde newtype provider behind the NonceSetDe decoder (node #115)

- Component: `foundation`, dependency `vendored-crates` (rmp_serde 1.3.0 generic; RE-001 owners.tsv gives two copies to crate:rmp_serde and one to component:action-wire by inventory only)
- Issue: #11389 (vendored-crates part p02)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation for the bytes; inference for the element type
- The binary was read as data and never executed.

## Result

Three 3,627-byte functions are `<&mut rmp_serde::Deserializer<ReadRefReader<[u8]>> as Deserializer>::deserialize_newtype_struct`
for the `NonceSetDe` newtype visitor. One build of [harness](harness/nonces/src/lib.rs) gives a body that is equal to all three
outside relocation fields, with every pointer-and-length text operand resolved in #115 to the same text.

| Start | End | Bytes | Raw equal |
| --- | --- | ---: | ---: |
| `0x17ca720` | `0x17cb54b` | 3,627 | 3,448 |
| `0x2f44ba0` | `0x2f459cb` | 3,627 | 3,448 |
| `0x47c1ba0` | `0x47c29cb` | 3,627 | 3,447 |

10,881 bytes, 10,343 raw-equal. The numbers are in [offline.log](offline.log). These are new windows; none of the three
extents was registered before.

## Observations

* The callers (`0x2923c4d`, `0x5b07c6d`) pass the name `NonceSetDe` (length 10). They are the 353-byte NonceSet
  decoders registered by RE-010-node115-l1-shared-nonce-set-byte-matches.
* #115 keeps the `VecDeque` `SeqVisitor::visit_seq` out of line (`0x481d7a0`, already registered from the
  RE-008-alt-spot-evm-outcome build for `VecDeque<Outcome>`, where `Outcome` is a `usize` newtype) and calls the
  serde default `Visitor::visit_i8` (`0x4d4b5a0`), which rejects signed integers.
* With the RE-010 element type `VecDeque<u64>` the body is 3,676 bytes (control 2 in the log). With `VecDeque<Nonce>`,
  `Nonce` a derived `u64` newtype, it is 3,627 bytes and equal.
* Codegen-unit placement decides whether `visit_seq` is inlined: with `codegen-units = 2` the same source gives 3,736 bytes
  (control 1); 16 (control 3) and 64 both give the equal body with this package name. 64 is recorded in the profile as a
  build device, not as a claim about the original build.

## Inferences and unknowns

* The element of `NonceSetDe` is an 8-byte newtype with a derived `Deserialize` (named `Nonce` here). Its real name and
  module are not read from #115; any 8-byte derived newtype gives the same code.
* `Holder` from the RE-010 harness is kept in the library but not used by this binary.
* Unwind tables are left to the bulk run (tools/unwind_compare_115.py).

## Reproduce

rustc 1.95.0, ThinLTO, opt-level 3, overflow checks; dependencies locked in `harness/Cargo.lock` (rmp 0.8.14, rmp-serde 1.3.0).

```sh
cd research/work-items/RE-008-node115-p02-nonce-set-provider/harness
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$TMPDIR/nonceset RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline
cd -
python3 research/work-items/RE-008-node115-p02-nonce-set-provider/census.py --verify --rebuild $TMPDIR/nonceset/release/deps
python3 tools/run_tests.py --only tests/test_p02_nonce_set_provider_115.py
```
