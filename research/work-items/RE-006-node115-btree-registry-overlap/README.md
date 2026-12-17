# RE-006 node #115: registry overlap of the three BTreeMap byte-match packets

- Component: `orderbook` (RE-006). Status: correction / accounting packet. No gate change.
- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Purpose: answers audit findings on 9f60bd244 (search) and d79bd6731 (mutation): how many windows of
  `RE-006-node115-btree-search-byte-matches`, `-helper-byte-matches` and `-mutation-byte-matches` were
  already registered in `research/byte-windows.json` (with shards).

## Reproduce

```bash
python3 research/work-items/RE-006-node115-btree-registry-overlap/overlap.py
python3 research/work-items/RE-006-node115-btree-registry-overlap/overlap.py --write
python3 -m unittest tests.test_btree_registry_overlap_115 -v
```

`overlap.py` loads the registry with `tools/byte_progress.load_registry` and, for each packet window,
lists registry windows with the identical extent (excluding entries whose source or evidence is that
packet itself) and registry windows that overlap it with another extent. "Source sha equal target"
means the registered source body hash equals the registered target body hash (raw-equal registration).
Without `--write` it fails if a recorded registry id disappears. Raw output: `offline.log`.

## Observations (overlap.json, registry state of 2026-12-17)

| Packet | Windows | Bytes | Already registered (same extent) | Source sha equal target | Net new |
| --- | ---: | ---: | ---: | ---: | ---: |
| search | 11 | 1,606 | 10 / 1,460 B | 10 | 1 window, 146 B (`0x35be3b0..0x35be442`) |
| helper | 44 | 35,008 | 44 / 35,008 B | 36 | 0 |
| mutation | 186 | 27,984 | 186 / 27,984 B | 186 | 0 |

## Inferences

- The three packets are independent corroboration of foundation-owned (`rust-alloc`) std
  monomorphizations. They are not first-party orderbook bytes and must not be counted towards the
  orderbook identity denominator.
- The packets own `records.json` files stay unchanged because their `verify.py` binds them against a
  fresh compile; this packet and the README correction sections carry the accounting.

## Unknowns

- Whether `0x35be3b0` qualifies for registration as a foundation window (needs a committed compiled
  source body); not registered here.
