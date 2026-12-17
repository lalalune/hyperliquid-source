# RE-015 / #3921: do the four L4 order producers compile from one Rust source?

- Component: `info-api`
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim: four complete FDEs match outside their relocation fields. No progress gate is requested.

| FDE | State list | Row type | Bytes | Raw-equal | Relocation bytes | Other differences |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| `0x22b6490..0x22b6cc3` | `+0x7c8` | 176-byte | 2,099 | 1,954 | 164 | 0 |
| `0x22b6cd0..0x22b7503` | `+0x1338` | 168-byte | 2,099 | 1,954 | 164 | 0 |
| `0x22b7510..0x22b7d43` | `+0x7c8` | 168-byte | 2,099 | 1,954 | 164 | 0 |
| `0x22b7d50..0x22b8583` | `+0x1338` | 176-byte | 2,099 | 1,954 | 164 | 0 |

One generic function, `orders::save_orders`, produces all four. The two row types compile to the
same bytes, so `verify.py` assigns them by relocation: it checks the linked destination of all
164 relocations, that each rebuilt symbol maps to exactly one address within an FDE, and that the
row type named by the rebuilt symbols agrees with the callee set. Batch 1 supplies the link from
callee set to row size (`0x2785d10` and `0x2774990` are the adapters its wrappers pass).

## Observed behavior

- Without a name, `0x23446c0` lists every asset: for each 0x510-byte dex record,
  `index * 10_000 + i` (both steps overflow-checked), then every spot position.
- With a name, 101 bytes or more gives error tag 344; otherwise the market's lookup runs. Either
  failure drops the error and returns, so no file is written and the caller sees nothing.
- Each asset's book supplies two order lists and a trigger list. The trigger list is converted and
  stored only when the second flag is set; otherwise it is dropped.
- Books go into a container keyed by book name. `0x2dc2a60` first turns a map with fewer than 32
  rows back into a deque, and turns a deque of 64 or more into a map when the key is new.
- The writer gets the container, or `(height, container)` when a height was supplied, and its
  result is discarded.

`src/info-api/src/save_l4_snapshots.rs` implements these rules with boundary tests.

## Inferred or unresolved

- Type and field names are inferred, as is the order of the two level lists (bids, then asks).
- The contents of the 168- and 176-byte rows beyond their destructor shape are unresolved.
- Callees are stand-ins with the observed call, layout and destructor shape. Their bodies,
  including `0x23446c0` and `0x2dc2a60`, are not compared or claimed.
- Inlining depends on codegen-unit placement. The harness uses five units and adds `filler`
  functions and small map instantiations only to keep the callees in other units. They are not
  node code and say nothing about the node's real module layout.
- The error enum carries 418 tags so that `Ok` takes niche 418; only tag 344 is used here.

## Reproduce

Requires rustc 1.95.0 on Linux x86-64 and the locked crates
(`cargo +1.95.0 fetch --locked` in `harness/`). No captured code is executed.

```sh
(cd research/work-items/RE-015-node115-info-api-identity-batch-2 && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-015-node115-info-api-identity-batch-2/verify.py --rebuild --self-test
python3 -m unittest tests.test_info_api_identity_batch_2_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml
```

`offline.log` holds the recorded output, including the nine rejected controls. The rebuild was
also repeated from a second checkout path with identical bodies and records.
The harness links MIT/Apache-2.0 crates only (`anyhow` 1.0.86, `tikv-jemallocator` 0.6.0 and
their build dependencies).

Next question: which source shape reproduces `0x514d080` and `0x2c7fd80`?
