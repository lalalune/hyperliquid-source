# RE-001 · Cargo replay of sealed target rows for 22 node #115 crates

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Refs [#3929](https://github.com/lalalune/hyperliquid-source/issues/3929).

**Question:** do these sources still reproduce the node's own results when built
by the pinned Rust 1.95.0 toolchain, at both optimization levels?

The [December 13 review](../RE-001-node115-progress-review-2026-12-13/modules.tsv)
recorded no manifest for any of these 22 crates. Six had no passing unit tests and
one only a packet fixture. The seven corpora below had only been replayed by packet
scripts using Rust 1.94.1 on an arm64 host.

## Complete corpora

| Crate | Target bodies | Sealed rows |
| --- | --- | ---: |
| [fee-window-scan](../../../src/node115-fee-window-scan/) | `0x36e1b10` | 6,741 |
| [fee-active-scaling](../../../src/node115-fee-active-scaling/) | `0x46a6860` | 4,691 |
| [mixed-tuple-threshold](../../../src/node115-mixed-tuple-threshold/) | `0x55ff9e0`, `0x2c6f290`, `0x55ff970` | 17,847 |
| [adjacent-last](../../../src/node115-adjacent-last/) | `0x5b2d510` | 3,373 |
| [wrapped-u64-search](../../../src/node115-wrapped-u64-search/) | `0x2ee0640`, `0x4551810` | 8,930 |
| [indirect-triplet-insert](../../../src/node115-indirect-triplet-insert/) | `0x26d4280` | 10,988 |
| [four-word-prefix](../../../src/node115-four-word-prefix/) | `0x2ce1730` | 4,293 |

## Existing unit tests, now run by Cargo

These 15 crates already test against target rows committed beside the source or in
their packets. They only lacked a manifest and lock. The row count is the number of
non-comment lines in the table each test reads.

| Crate | Target rows |
| --- | ---: |
| [decimal96-normalize](../../../src/node115-decimal96-normalize/) | 9,856 |
| [quantity-preparation](../../../src/node115-quantity-preparation/) | 2,540 and 50 |
| [ipv6-groups](../../../src/node115-ipv6-groups/) | 85 |
| [packed-millis](../../../src/node115-packed-millis/) | 75 |
| [spot-decimal](../../../src/node115-spot-decimal/) | 73 |
| [quantity-change](../../../src/node115-quantity-change/) | 61 |
| [symbol-prefix](../../../src/node115-symbol-prefix/) | 60 |
| [limb-add-family](../../../src/node115-limb-add-family/) | 56 |
| [margin-row](../../../src/node115-margin-row/) | 55 |
| [raw-threshold](../../../src/node115-raw-threshold/) | 52 |
| [u64-key-hash](../../../src/node115-u64-key-hash/) | 41 |
| [snapshot-selectors](../../../src/node115-snapshot-selectors/) | 24 |
| [exchange-freeze-prelude](../../../src/node115-exchange-freeze-prelude/) | 23 |
| [gossip-reload](../../../src/node115-gossip-reload/) | 16 |
| [weighted-fastfold](../../../src/node115-weighted-fastfold/) | 14 |

## Observations

All 56,863 corpus rows and all 15 unit suites pass in debug and release builds on
x86-64. The corpus expectations come from evaluating the target's instructions, and
were sealed before the Rust was written. They are read unchanged from these packets:
[fee scan](../RE-004-fee-window-scan-115/),
[fee scaling](../RE-004-fee-active-scaling-rust-115/),
[tuple threshold](../RE-001-mixed-tuple-threshold-115/),
[adjacent records](../RE-001-adjacent-last-115/),
[wrapped search](../RE-001-wrapped-u64-search-115/),
[triplet insertion](../RE-001-indirect-triplet-insert-115/) and
[four-word prefix](../RE-005-four-word-prefix-115/).
No library source changed.

## Negative controls

[The replay test](../../../tests/test_sealed_corpus_crates_115.py) compiles 38
wrong sources: 23 against the corpora, and one for each unit suite. Each builds and
then fails a test. They cover signed against unsigned ordering, equality, the
20-byte key length, saturation, inactive payload bytes, the wrapped pivot shortcut,
insertion stability and the charge kept after a failed read. One wrong source per
unit suite shows that its rows are compared, not that they cover every path.

## Reproduction

```sh
python3 -m unittest -v tests/test_sealed_corpus_crates_115.py
```

[offline.log](offline.log) has the per-crate commands and results. Cargo 1.95.0 is
required; without it the test reports a skip, not a pass.

## Limits

The manifests have no external dependencies. Only four-word-prefix has a local one,
the reader crate it already used. They are build descriptions for these
fragments, not recovered node manifests. Nothing here compares machine code, and
the premises and excluded inputs in each original packet still apply. No captured
binary was executed, and no gate or byte count changes.
