# RE-010 #3919 ordinary perpetual fills after integration

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [original experiment](../README.md) predates the integrated exchange
sweep. Its files and hashes remain intact. This follow-up used
`176a960e886de755de7eacbef4e398a2edbd5b25`.

## Observations and scope

The [probe comparisons](static.log) differ only in tool version lines.
[Maker bytes](../../maker-builder-3919/static.log) map all four rest copies
to slot +0x78. The [limit inputs](../../limit-inputs-3919/static.log) show
0x23f5664 testing that lane and 0x23f5752 testing incoming +0x10 against
the same absent marker. Each condition selects its own optional pointer
before 0x23f56e0 or 0x23f57c5. None of these selections uses the order ID.
The lifetime revision cited in the original experiment was unavailable
locally. All 22 instruction samples in [the earlier log](../static.log)
were checked directly against the ELF. This does not replay that missing
revision's entire trace.

The current exchange already prices both roles, applies DEX and account
settings, retries a maker after funding, and handles priority and reduction
queues. The gap was ownership. A batch maintained a separate map, and
direct limit execution could read conflicting terms for the same ID.
The live maker and pending taker now supply the terms used by
`match_perp_maker` for both sizing and the resulting fill. Shared spot
contexts still accept external terms. The perpetual batch continues
updating its caller-visible map. Neither a stale entry nor a missing
entry changes the live order. The existing append path retains priority,
original size and reduce-only ordering.

[Offline output](offline.log) includes two failed controls on
`38362773bb6113736a7bf2a6af2315667fafc6ae` during integration. In the
first, the original lookup returned fee 0 for a fee-13 maker. The next
run used the live orders but my integer expectation of 1300 failed.
The native fee code divides first at 0x3c15f4e using 100000.0 from
0x459510, multiplies at 0x3c15f56 and truncates at 0x3c15f8a. At
200 lots × 50000 the binary64 product is 1299.9999999999998. The test
now checks 1299. The existing fee arithmetic is unchanged. It also checks
an absent maker against a stale entry, a present zero-fee taker whose
remainder becomes a maker, and a size reduction that retains its builder.

## Reproduction

Use a scratch checkout with cached dependencies and the #115 FDE index.
The [original probe](../../maker-builder-3919/projection.rs) can be appended
to a scratch copy of trading.rs after changing its tuple to
`(entry.clone(), entry.pending.as_book_request())`. Run it as an exchange
integration test with the filter `builder_projection -- --exact --nocapture`.

```sh
p=research/work-items/RE-010-node115-exchange-perp-match-entry
w=work/projection3919
mkdir -p "$w"
sha256sum artifacts/node/115/hl-node
readelf -SW artifacts/node/115/hl-node | grep -E ' \.rodata | \.text '
for f in maker-builder-3919 limit-inputs-3919; do
  python3 -B "$p/$f/probe.py" > "$w/$f.log"
  sha256sum "$w/$f.log"
  diff -u "$p/$f/static.log" "$w/$f.log"
done
export CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0
cargo +1.95.0 test --offline --locked --manifest-path src/node115-orderbook/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml -- --test-threads=1
```

The section headers give the .text VA minus file offset of 0x1000 and
the .rodata VA equal to its file offset. Recheck the instruction samples
and the rounding control with the following snippet.

```python
from pathlib import Path
import struct
node = Path("artifacts/node/115/hl-node")
evidence = Path("research/work-items/RE-010-node115-exchange-perp-match-entry/maker-projection-3919/static.log")
with node.open("rb") as binary:
    count = 0
    for row in evidence.read_text().splitlines():
        pc, data, *_ = row.split()
        if not (len(pc) == 7 and pc[0] == "2"):
            continue
        expected = bytes.fromhex(data)
        binary.seek(int(pc, 16) - 0x1000)
        actual = binary.read(len(expected))
        assert actual == expected, pc
        print(pc, actual.hex())
        count += 1
    print("instruction samples", count)
    binary.seek(0x459510)
    raw = binary.read(8)
    denominator, = struct.unpack("<d", raw)
    product = 13 / denominator * 10000000
    print("0x459510", raw.hex(), denominator, product.hex(), product, int(product))
```

Suite logs retain summaries and named reruns. Vendor warnings and the
unused import in perp_match_size remain. This run covered exchange and
orderbook. It did not compile hl-node. Ledger persistence, other order
families, native execution, ABI and binary equivalence remain outside the
test. No instruction-byte masks or gate changes.
