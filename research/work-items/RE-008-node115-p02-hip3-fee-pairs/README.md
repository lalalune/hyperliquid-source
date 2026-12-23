# RE-008 · pair visitor of the HIP-3 deployer-fee list (node #115)

- Component: `foundation`, dependency `vendored-crates` (serde_core 1.0.229 generic `TupleVisitor::visit_seq`)
- Issue: #11389 (vendored-crates part p02)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation for the bytes; inference for the key type
- The binary was read as data and never executed.

## Result

Three 335-byte functions are `<TupleVisitor<K, Hip3DeployerFeeState> as Visitor>::visit_seq::<SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error>>`,
the path rmp_serde takes when a two-element tuple arrives as a msgpack bin. One build of [harness](harness/l/src/dex.rs) gives a
body equal to all three outside relocation fields; the census operand check resolves every call and data field to the same place.

| Start | End | Bytes |
| --- | --- | ---: |
| `0x1821dd0` | `0x1821f1f` | 335 |
| `0x2f9da40` | `0x2f9db8f` | 335 |
| `0x47ed0b0` | `0x47ed1ff` | 335 |

1,005 bytes, 925 raw-equal (numbers in [offline.log](offline.log)). New windows; none of the extents was registered before.

## Observations

* Each function has one caller, inside the registered
  `any_inner::<TupleVisitor<usize, Hip3DeployerFeeState>>` windows of RE-007-node115-dex-registry-identity-batch-9
  (`0x1b2dc10`, `0x3072530`, `0x48cba50`).
* #115 decodes the first byte through an out-of-line default `Visitor::visit_u8` that returns `invalid_type`
  (`0x5380020` in the `0x47ed0b0` copy). A `usize` key would accept the byte inline: the unchanged batch-9 harness
  gives a 318-byte body (control in the log).
* With the key a derived newtype `DexAsset(usize)` (serde's `U8Deserializer` forwards `deserialize_newtype_struct`
  to `visit_u8`, which a derived newtype visitor does not implement) the body is 335 bytes and equal. The registered
  `any_inner` caller is still equal with this key.

## Inferences and unknowns

* The key of the `df` list of `MainOrHip3::Hip3` is an 8-byte derived newtype. Its name (`DexAsset` here) and module are
  not read from #115; any derived newtype of a `usize` gives the same code.
* The harness is RE-007-node115-dex-registry-identity-batch-9 with only that key changed (in `harness/l/src/dex.rs`).
* Unwind tables are left to the bulk run (tools/unwind_compare_115.py).

## Reproduce

rustc 1.95.0, ThinLTO, opt-level 3; dependencies locked in `harness/Cargo.lock`.

```sh
cd research/work-items/RE-008-node115-p02-hip3-fee-pairs/harness
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$TMPDIR/hf RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked
cd -
python3 research/work-items/RE-008-node115-p02-hip3-fee-pairs/census.py --verify --rebuild $TMPDIR/hf/release/deps
python3 tools/run_tests.py --only tests/test_p02_hip3_fee_pairs_115.py
```
