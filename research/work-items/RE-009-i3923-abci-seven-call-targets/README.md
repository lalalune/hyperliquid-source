# RE-009 #3923 · Seven direct targets outside the ABCI inventory

[targets.tsv](targets.tsv) records all 22 direct call or jump sites from
18 callers to the seven functions requested in [#3923](https://github.com/lalalune/hyperliquid-source/issues/3923).
They cover 18,340 bytes. At `d6bea739e5` all seven lack registered windows.
This assigns follow-up work and makes no changes to window ownership, code
coverage, inventories or acceptance gates.

| Target | Bytes | Suggested owner | Evidence |
| --- | ---: | --- | --- |
| 0x25dd010 | 1,096 | orderbook #3915 | OrderCore writer in the orderbook inventory |
| 0x29f9300 | 1,248 | Rayon #11389 | Both library Locations and the join callers |
| 0x2d1d880 | 4,570 | l1-shared #3914 (lead) | Gate 0x2d1d600 and timed wrapper 0x2c7e0b0 |
| 0x3fd2880 | 1,089 | serde_json #11389 | Locations in read.rs and de.rs |
| 0x5185700 | 3,992 | l1-shared #3914 (lead) | Gate 0x5185480 and timed wrapper 0x5617780 |
| 0x51866a0 | 3,992 | l1-shared #3914 (lead) | Gate 0x5185200 and timed wrapper 0x5617ba0 |
| 0x5b2a130 | 2,353 | node-runtime #3927 | group_and_seq_sampler.rs line 169, column 10 |

## Why these owners

- **Order writer.** The ABCI reference at 0x260dfbc is a tail jump.
  Four other call sites belong to two trigger and two trailing-stop writers.
  The callee in turn calls the Relationships writer at 0x260dfe0 and the
  client ID writer at 0x260e230. This supports the manual entry in the
  [orderbook inventory](../RE-006-i3915-orderbook-function-inventory/inventory.tsv)
  despite the absence of a source Location.
- **Library code.** The [vendored code review](../RE-001-node115-vendored-crates-owner-evidence/functions.tsv)
  identifies Rayon and serde_json. The Rayon function has two calls from
  the join at 0x2957750, one from its stack job and one from the ABCI root
  launcher. The JSON reader has one caller in ABCI and another in EVM.
  The shared source Locations support dependency assignments in both cases.
- **Hyperliquidity.** All three functions reference books.rs at 19:47.
  The original owner table uses this as an orderbook lead. The [orderbook
  review](../RE-006-i3915-orderbook-ownership-inventory/README.md) treats
  books.rs as a shared accessor. Each function has exactly two observed
  direct callers, the corresponding [ensure_orders gate and timed wrapper](../RE-009-i3923-hyperliquidity-ensure-orders-115/README.md).
  The serializers of spot_to_range and ensure_order_bucket_guard at
  0x2d1f980 and 0x5188d10 are assigned to l1-shared by the
  [field-name rule](../RE-001-node115-l1-shared-binary-inventory/inventory.tsv). The caller pairs
  support routing these three bodies there. This remains an inference,
  especially for 0x2d1d880 where the neighbouring functions suggest orderbook.
- **Sampler.** The [ownership rules](../RE-001-node115-ownership-rules/effects.tsv)
  give the sampler a strong R5a assignment. Its five calls come from two
  ABCI functions. The number of call sites and number of callers differ.

## Reproduce

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The verifier reads the captured ELF as data. It uses the repository's
function-owner decoder and Capstone. Run from the repository root.

```sh
p=research/work-items/RE-009-i3923-abci-seven-call-targets
python3 -B "$p/owners.py" | diff -u "$p/targets.tsv" -
python3 -B "$p/owners.py" --full | diff -u "$p/targets.tsv" -
python3 -B tools/run_tests.py tests --only tests/test_abci_seven_call_targets_115.py
```

The fast pass first filters candidate functions by E8/E9 displacements.
Both passes then decode instructions from the start of each selected
.text FDE and check each destination and complete caller extent.
The full pass skips the byte prefilter. Addresses are ELF virtual addresses.
Locations are RIP-relative references to Rust source records. Paths under
z_vendor omit the build prefix. The search excludes indirect calls, data
pointers, conditional branches and code outside indexed function extents.
