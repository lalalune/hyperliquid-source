# RE-001 · Cargo replay of sealed corpora for five node #115 crates

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Refs [#3929](https://github.com/lalalune/hyperliquid-source/issues/3929).

**Question:** do these sources still reproduce the node's own results when built
by the pinned Rust 1.95.0 toolchain, at both optimization levels?

The [December 13 review](../RE-001-node115-progress-review-2026-12-13/modules.tsv)
recorded no passing tests and no manifest for these five crates. Their corpora had
only been replayed by packet scripts using Rust 1.94.1 on an arm64 host.

| Crate | Target bodies | Sealed rows |
| --- | --- | ---: |
| [fee-window-scan](../../../src/node115-fee-window-scan/) | `0x36e1b10` | 6,741 |
| [fee-active-scaling](../../../src/node115-fee-active-scaling/) | `0x46a6860` | 4,691 |
| [mixed-tuple-threshold](../../../src/node115-mixed-tuple-threshold/) | `0x55ff9e0`, `0x2c6f290`, `0x55ff970` | 17,847 |
| [adjacent-last](../../../src/node115-adjacent-last/) | `0x5b2d510` | 3,373 |
| [wrapped-u64-search](../../../src/node115-wrapped-u64-search/) | `0x2ee0640`, `0x4551810` | 8,930 |

## Observations

All 41,582 rows match in debug and release builds on x86-64. The expected values
come from evaluating the target's instructions, and were sealed before the Rust
was written. They are read unchanged from these packets:
[fee scan](../RE-004-fee-window-scan-115/),
[fee scaling](../RE-004-fee-active-scaling-rust-115/),
[tuple threshold](../RE-001-mixed-tuple-threshold-115/),
[adjacent records](../RE-001-adjacent-last-115/) and
[wrapped search](../RE-001-wrapped-u64-search-115/).
No library source changed.

## Negative controls

[The replay test](../../../tests/test_sealed_corpus_crates_115.py) compiles 17
wrong sources, three or four per crate. Each builds and then fails the corpus
comparison. They cover signed against unsigned ordering, equality, the 20-byte
key length, saturation, inactive payload bytes and the wrapped pivot shortcut.

## Reproduction

```sh
python3 -m unittest -v tests/test_sealed_corpus_crates_115.py
```

[offline.log](offline.log) has the per-crate commands and results. Cargo 1.95.0 is
required; without it the test reports a skip, not a pass.

## Limits

The manifests have no dependencies. They are build descriptions for these
fragments, not recovered node manifests. Nothing here compares machine code, and
the premises and excluded inputs in each original packet still apply. No captured
binary was executed, and no gate or byte count changes.
