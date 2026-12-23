# RE-007 #3916 · SpotClearinghouse state read by serde_json

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: what separates the harness reader of the spot clearinghouse state from the node's 0x406a900?

## Result

The complete function 0x406a900..0x406ee5b (17,755 bytes, one FDE) equals the compiled `deserialize_struct` of serde_json 1.0.154
with the derived visitor of the harness record `SpotClearinghouse` inlined, outside the recorded four-byte relocation fields.
The [vendored-p05 JSON harness](../RE-001-node115-vendored-p05-json-access/README.md) is changed by [harness.patch](harness.patch)
and built by [build.sh](build.sh). [census.json](census.json) holds the operands and relocations, [bodies.bin](bodies.bin) the
compiled body, [offline.log](offline.log) the output of the runs. The same build also gives DedupSortedIter::next 0x3651d70 and
0x36537b0, which another worker holds; they are not counted here.

## What the differences were

| field | before | now | target evidence |
| --- | --- | --- | --- |
| `native_token` | `Option` with a default attribute | `Option` without one | found by comparing whole bodies; its separate effect was not isolated |
| `eec` | counter with fields n, t | `BucketCounter` | the call at +0x9d3 goes to a 1,807-byte reader (0x4075fc0), the size of the harness reader of that record |
| `daily_exchange_scaled_and_raw_vlms` | newtype around the map | the map | the two error temporaries at +0x166c and +0x34d8 use the stack slot 0x910 of the plain maps, a newtype gives 0x318 |
| `pmr` | newtype tried in between | the map | the same at +0x1869 and +0x3408 |

The nested `SpotMeta` uses `frozen_users: Option<BTreeSet<User>>` and `IndexMap::default()`, as its own reader 0x40a9490 needs
([spot and outcome packet](../RE-008-node115-json-spot-outcome/README.md)).

Codegen units: with Cargo's default of 16, or with 32, the same source gives 32,433 bytes, because the state words of the
unfinished record are copied to a second set of stack slots on every error path. With 12 units the reader has the node's form.
Only the neighbours of the reader in its unit change. `risk.rs` iterates the state's trees by value, which makes rustc open up the
tree drops where the node has them opened. Both are build conditions. They do not show how the node's own crates are split.

## Observed, inferred, unknown

* Observed: equal length and bytes outside relocation fields. Direct calls land on unwind-table starts, and the strings,
  constants, jump tables and relocated data they use are compared with the target. A second build in a fresh directory gave the
  same body.
* Inferred: record and field types follow from layout, called readers and instruction order. Type names are the harness's.
* Negative control: a flipped bit in any part of the body outside the relocation fields is rejected.
* Not checked: LSDA contents, whether each callee body is matched, and the values of the masked fields, which no link produced.
  No gate changes.

## Still different in the same or neighbouring builds

| record | target | target bytes | harness bytes |
| --- | --- | ---: | ---: |
| SpotClearinghouse, low-address band | 0x1eeeca0 | 17,243 | 17,707 |
| Clearinghouse | 0x1f5e410, 0x407a530 | 19,132 and 18,835 | 18,711 and 19,062 |
| Oracle | 0x1f09a80, 0x40f1c60 | 12,082 and 20,553 | 12,104 and 19,877 |
| ReferenceOracle | 0x1f053d0, 0x3ff7d80 | 8,156 and 8,953 | 8,271 and 8,996 |

## Reproduce

```sh
p=research/work-items/RE-007-risk-spot-clearinghouse-json
d=$(mktemp -d); bash $p/build.sh $d
python3 -B $p/census.py --verify --rebuild $d/target/release/deps
python3 tools/run_tests.py --only tests/test_risk_spot_clearinghouse_json_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

rustc 1.95.0, opt-level 3, overflow checks, thin LTO, 12 codegen units, no incremental build. All crates are vendored in this
repository. No captured code was run.
