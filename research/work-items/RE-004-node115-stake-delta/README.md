# RE-004 · #3913 · Incremental staking discount

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Rust](../../../src/node115-fees/src/stake_delta.rs), with the shared ledger in
[referral_volume.rs](../../../src/node115-fees/src/referral_volume.rs). Static only.

## Evidence

Change types: non-ui

Proof of change: one complete first-party FDE and the library iterator it calls.

| ELF VA | Bytes | Result |
| --- | ---: | --- |
| `0x3c154d0..0x3c15802` | 818 | 766/766 bytes outside 13 relocations equal, 769 raw equal |
| `0x4561f70..0x4561fd6` | 102 | raw equal, no relocations (`VecDeque::iter`, alloc, 56-byte rows) |

Every linked destination is checked. The 16- and 8-byte constants named by
seven relocations are compared with the bytes in the rebuilt object.
[records.json](records.json) has the target body, digests, raw differences
and bindings. [rebuilt.hex](rebuilt.hex) and [ring.hex](ring.hex) are the
unlinked Rust bodies. Two fresh builds were identical and each of 818 one-bit
changes to the target failed.

## Observations

- Both fee calculators call it through slot 0x64e9638: 0x3c160c5 in 0x3c15ba0
  and 0x3c16d3f in 0x3c16680.
- A nonzero `cl` returns the empty tag.
- The function takes **two** addresses and returns an optional value. The
  closure dossier describes only the first address comparison and tier scan.
- `rsi` selects a stake: zero for the all-`ff` and all-`fe` addresses, a missing
  row or a missing state, otherwise row +0x28. `rdx` has no address exemption.
- Tiers are 16-byte (minimum, discount) rows at tracker +0x38/+0x40. The scan
  stops on `minimum > stake`, so equality qualifies and a NaN minimum is passed.
- A selected discount equal to zero returns the empty tag.
- Otherwise the result is `scale * max(first - second, 0)` with the second
  address's row +0x28 stake and +0x78 scale (0 and 1 when absent).
- The second address's ledger is summed from 0x3c156cd and the sum is then
  discarded. Only the carry report through 0x64e4ea8 is observable.

## Inference and limits

Names are inferred. Summing with `fold` reproduces the register that holds the
second row. A `for` loop also gives 205 instructions but holds that row in a
different register, which does not prove the original source text. `market` is
an unnamed byte. Types other than the consulted words are projections.

The user lookup (0x4716f00, vendored indexmap) is a stand-in reached through a
masked call. The tree iterator (0x37c6220), the report hook and the source
coordinates in its Location also remain outside this comparison. No component
gate changes. `identity` stays false.

Not matched: a candidate for the sibling 0x3c15810 reaches the target's 231
instructions from the same helpers but keeps its return value in a different
register. It is not registered or included here.

## Verify

```sh
p=research/work-items/RE-004-node115-stake-delta
python3 "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml --lib stake_delta
python3 -m unittest tests.test_stake_delta_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Rust 1.95.0, LLVM 22.1.2, edition 2021, optimization level 3, checked overflow,
16 codegen units and an import limit of 40, as in the
[referral selector](../RE-004-node115-referral-volume/README.md).
