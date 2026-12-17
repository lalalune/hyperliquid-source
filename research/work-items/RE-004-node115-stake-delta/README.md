# RE-004 · #3913 · Staking discount differences

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Rust](../../../src/node115-fees/src/stake_delta.rs), with the shared ledger in
[referral_volume.rs](../../../src/node115-fees/src/referral_volume.rs). Static only.

## Evidence

Change types: non-ui

Proof of change: two complete first-party FDEs and the library iterator one of
them calls, all from one build.

| ELF VA | Bytes | Result |
| --- | ---: | --- |
| `0x3c154d0..0x3c15802` | 818 | 766/766 bytes outside 13 relocations equal, 769 raw equal |
| `0x3c15810..0x3c15b93` | 899 | 859/859 bytes outside 10 relocations equal, 861 raw equal |
| `0x4561f70..0x4561fd6` | 102 | raw equal, no relocations (`VecDeque::iter`, alloc, 56-byte rows) |

Every linked destination is checked. Constants named by relocations are
compared with the bytes in the rebuilt object. [records.json](records.json) has
the target bodies, digests, raw differences and bindings. The `.hex` files are
the unlinked Rust bodies. Two fresh builds were identical, and every one-bit
change to either target body failed.

## Observations

Both functions take a tracker, **two** addresses and a market byte.

- Both fee calculators, 0x3c15ba0 and 0x3c16680, call both functions, through
  slots 0x64e9638 (0x3c160c5, 0x3c16d3f) and 0x64e9640 (0x3c16362, 0x3c1708a).
- `rsi` selects a stake: zero for the all-`ff` and all-`fe` addresses, a missing
  row or a missing state, otherwise row +0x28. `rdx` has no address exemption.
- Tiers are 16-byte (minimum, discount) rows at tracker +0x38/+0x40. The scan
  stops on `minimum > stake`, so equality qualifies and a NaN minimum is passed.
- The second address supplies row +0x28 stake and +0x78 scale (0 and 1 when
  absent), and its ledger is summed with a saturating, reported carry.

0x3c154d0 returns an optional value. A nonzero market byte or a selected
discount equal to zero gives the empty tag. Otherwise the value is
`scale * max(first - second, 0)`. The ledger sum is discarded, so only its
carry report through 0x64e4ea8 is observable.

0x3c15810 returns zero once the ledger sum reaches 100,000,000,000
(`sum >> 11 > 0x2e90edc`), before it looks at the market. A nonzero market byte
returns tracker +0x90 unchanged. Otherwise a first discount that is not greater
than zero gives zero, and the rest is `max(scale * (first - second), 0)`. The
clamp is applied after scaling here and before it in 0x3c154d0.

## Inference and limits

Names are inferred and `market` is an unnamed byte. Types other than the
consulted words are projections. Three choices were found by comparing code
generation and do not establish the original source or build:

- Summing with `fold` reproduces the register holding the second row in
  0x3c154d0. A `for` loop has as many instructions but different registers.
- 0x3c15810 needs two codegen units. With sixteen, LLVM does not see the tree
  iterator's body beside its caller, does not mark the final `maxnum` as a tail
  call, and keeps the return value in another register.
- `tree_next` is a private forwarder to the public tree iterator. The target
  calls the iterator (0x37c6220) directly, so that edge is masked, not proven.

The user lookup (0x4716f00, vendored indexmap) is also a stand-in behind a
masked call. The report hook and the source coordinates in its Location remain
outside this comparison. No component gate changes. `identity` stays false.

## Verify

```sh
p=research/work-items/RE-004-node115-stake-delta
python3 "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml --lib stake_delta
python3 -m unittest tests.test_stake_delta_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Rust 1.95.0, LLVM 22.1.2, edition 2021, optimization level 3, checked overflow
and two codegen units, with no LLVM options.
