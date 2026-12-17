# RE-015 / #3921: do two `save_l4_snapshots.rs` wrappers compile from one Rust source?

- Component: `info-api`
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim: both complete FDEs match outside their relocation fields. No progress gate is requested.

| FDE | Bytes | Raw-equal | Relocation bytes | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x273bb10..0x273bd19` | 521 | 453 | 72 | 0 |
| `0x273bd20..0x273bf29` | 521 | 453 | 72 | 0 |

One generic function, `save::save_snapshot`, produces both. They differ only in the list
offset (`+0x970`, `+0x14e0`) and four callees. `verify.py` also checks the linked
destination of all 36 relocations and both panic locations (`save_l4_snapshots.rs:51`,
columns 45 and 80).

## Observed behavior

- The height at state `+0x28` is read only when the last argument is true.
- With no selection, the wrapper collects one row per list item, sorts them, writes the
  file, discards any write error and drops the rows. With a height, it writes the pair
  `(height, rows)`.
- With a selection, it forwards the optional name, two flags, height and path to one of two
  order producers, chosen by a third flag. The producers receive 176- and 168-byte row adapters.
- `0x2daff70` sorts 80-byte rows by their first 20 bytes (`memcmp`), keeps the last duplicate,
  and uses a deque through 64 rows and a B-tree map above that.
- `0x22b6490` rejects names of 101 bytes or more with error tag 344. Its second flag controls
  the additional order list, consistent with `includeTriggerOrders`.
- `0x26a4970` returns success immediately for `/dev/null`, takes a separate branch for the
  extension `rmp` (ASCII case ignored), and otherwise emits JSON.

`src/info-api/src/save_l4_snapshots.rs` implements these rules with boundary tests.

## Inferred or unresolved

- Type and field names are inferred. The first flag is taken as `includeUsers` from the
  request's field order.
- The state pointer lacks a dereferenceability guarantee in the target. A `&Box<State>`
  parameter after argument promotion reproduces that; the original owner type is unknown.
- The third flag's meaning, row contents and `rmp` encoding are unresolved.
- Harness callees are stand-ins that supply call, layout and destructor shape. Their bodies
  are not compared or claimed, including the four 2,099-byte order producers.

## Reproduce

Requires rustc 1.95.0 on Linux x86-64 and the locked crates
(`cargo +1.95.0 fetch --locked` in `harness/`). No captured code is executed.

```sh
(cd research/work-items/RE-015-node115-info-api-identity-batch-1 && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-015-node115-info-api-identity-batch-1/verify.py --rebuild --self-test
python3 -m unittest tests.test_info_api_identity_batch_1_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml
```

`offline.log` holds the recorded output, including the seven rejected controls.
The harness links MIT/Apache-2.0 crates only (`anyhow` 1.0.86, `tikv-jemallocator` 0.6.0 and
their build dependencies).

Next question: which row types reproduce the order producers `0x22b6490`, `0x22b6cd0`,
`0x22b7510` and `0x22b7d50`?
