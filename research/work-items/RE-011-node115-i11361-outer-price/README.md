# RE-011 · #11361 / #3922 · Source of the outer transaction gasPrice

Component `evm-rpc`. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Successful ordinary dynamic transactions derive the outer `gasPrice` from
the selected block and the two limits.** The constructor sets the price
present even when its value is zero. For the three dynamic types, use this
rule with unsigned 128-bit limits and a zero-extended 64-bit base.

```text
None       => max_fee
Some(base) => base + min(priority, max_fee.saturating_sub(base))
```

A stored price would have to be the result of this computation for that
block. There is no independent price operand on these branches. A present
zero base can therefore produce a different result from an absent base.
The system-list builder explicitly passes absence.

## Scope and prior evidence

The [readers](../RE-011-node115-i11361-feecaps-readers/README.md) bind the
seven registrations and successful item paths. The
[writers](../RE-011-node115-i11361-feecaps-writer/README.md) bind their
transaction tags, projected operand layouts and JSON field order. The
[constructor](../RE-011-evm-rpc-transaction-16ef450/README.md) identifies
the projection at `0x16ef450`. The new link here follows the block prefix
through the two ordinary converters to the constructor's optional input,
contrasts that input with the system-list path and checks how its result
reaches the outer quantity writer.

| Selected RPC methods | Successful transaction item | Base source |
| --- | --- | --- |
| `eth_getTransactionByHash`, `eth_getTransactionByBlockNumberAndIndex`, `eth_getTransactionByBlockHashAndIndex` | Single result | Selected block prefix |
| `eth_getBlockByNumber`, `eth_getBlockByHash` with full transactions | Per item | Shared block prefix |
| `eth_getSystemTxsByBlockNumber`, `eth_getSystemTxsByBlockHash` | Per item | Explicitly absent |

Null misses, hash-only views, omitted transaction collections and empty
arrays have no such item. The selected dynamic types are 2, 3 and 4.
Fixed-price types 0 and 1 use the inner `gasPrice` between `nonce` and
`gas` and suppress the outer copy. Dynamic items keep both cap fields in
the inner group, with the additional `gasPrice` after `from`.

## Evidence

Addresses are linked ELF virtual addresses. Stack offsets are hexadecimal
relative to the local RSP after frame allocation. The [store projections](../RE-011-i3922-store-projections/README.md),
[fee history](../RE-011-node115-fee-history-block-entries/README.md) and
[receipt projection](../RE-011-i3922-receipt-effective-price/README.md)
support interpreting the block prefix at +0/+8 as an optional base fee.
The observed words, offsets, transfers and arithmetic below stand apart
from that field-name inference.

### Ordinary projections

Both store polls call `0x2a0bf50` and retain the first word in R15. The
selected 0/1 cases pass tests against 4, 3 and 2. The second word travels
in the low half of XMM0 via a spill at +0. The 0x378-byte copies include
both words.

* Single result at `0x2a0c920`. Call `0x2a0c9d6` returns data at +490.
  Load `0x2a0ca26` takes +498. Stores `0x2a0cb63` and `0x2a0cb6b` place
  the pair at +b0. The copy from +b0 to +490 feeds the call at
  `0x2a0cd71` through slot `0x64e2250` to `0x171fb30`. Its input copy
  goes to +780. The first 16 bytes go to +b0 at `0x171fb99` and
  `0x171fba1`, then +108 at `0x171ffe9` and `0x171fff1`. The constructor
  call at `0x17201a5` takes RDX = RSP + e8. Thus 108 − e8 = 20.
* Full block at `0x2a0b330`. Call `0x2a0b3fa` returns data at +80.
  Load `0x2a0b442` takes +88. Stores `0x2a0b56f` and `0x2a0b577` place
  the pair at +460. The copy from +460 to +cd8 feeds the call at
  `0x2a0b784` through slot `0x64e2258` to `0x1720370`. Its input copy
  goes to +578. The 0x300-byte header copy at `0x17206ba` goes to +a40.
  Zero at `0x1720713` skips the full path. The first 16 bytes go to
  +160 at `0x1720748` and `0x1720750`, then +198 at `0x1720a40` and
  `0x1720a48`. The per-item call at `0x1720bf7` takes RDX = RSP + 178.
  Thus 198 − 178 = 20.

For comparison the [system builder](../RE-011-i3922-system-tx-builder-115/README.md)
at `0x232dff0`, reached at `0x2a0bdc8`, writes zero to +128 at
`0x232e456`. The call at `0x232e5e3` takes RDX = RSP + 108.
Thus 128 − 108 = 20 and the discriminant itself is zero.

### Constructor to JSON

1. Signed tables at `0x47ed18`, `0x47ed2c` and `0x5ea76c` select raw
   tags 5, 2 and 7 for types 2, 3 and 4 respectively. At `0x16ef47f`
   the constructor compares the dword at metadata +20 with 1. The
   present case reads a u64 at +28. Tables `0x47d430`, `0x47d444` and
   `0x47d458` select operand offsets by tag. In the three selected arms
   the cap starts at envelope +50 and the priority at +60. Each is a
   little-endian pair of u64 limbs. The absent branch at `0x16ef545`
   takes the cap.
2. From `0x16ef50e` the two-limb comparison selects the base with zero
   high limb if the cap is below it. Otherwise `0x16ef522` subtracts the
   base from the cap, `0x16ef55f` through `0x16ef575` select the smaller
   unsigned pair with `cmovb`, and `0x16ef579` adds back the base with
   carry. This sum cannot exceed the cap on the adding branch. For a
   cap below base the receipt formula returns the cap, so reusing that
   formula for the transaction quantity would change this boundary.
3. At `0x16ef5cb` through `0x16ef5de` the constructor writes the words
   (1, 0) and the low/high price at row +10/+18. The adapter tests
   presence and reads the limbs at `0x22e0686` and `0x22e068f`. At
   `0x22e06e4` through `0x22e0723` raw tags 3 and 4 suppress the outer
   price. Both high-limb cases retain presence for these dynamic tags.
   At `0x22e07c7` through `0x22e07e4` the output at stack +90 receives
   presence at +1c0 and a zero-extended quantity at +1c8.
4. From `0x299dfbf` the outer writer handles `from`, tests +1c0 and calls
   `0x2595980` with the eight-byte `gasPrice` key. The quantity path at
   `0x2595a05` skips the presence word, selects `0x29fcd50` and passes
   the resulting text to `0x25bf160`. The loops at `0x29fce60` and
   `0x29fce90` emit minimal lowercase hex for one or two limbs, including
   one digit for zero. The constants include the `0x` prefix and alphabet.

## Offline replay

From the repository root with Python 3.14.10, Capstone 5.0.7 and
pyelftools 0.33, run

```sh
set -eu
d=research/work-items/RE-011-node115-i11361-outer-price
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/verify.py" | cmp - "$d/offline.log"
```

The capture used `python3 -B "$d/verify.py" > "$d/offline.log"`.
The [log](offline.log) records 11 FDE and CIE locations, exclusive extents
and full body digests, five relocation slots, 11 data slices and 297
selected instructions with raw bytes. `[@VA]` resolves RIP-relative
operands. No bytes are masked. The script reads the pinned ELF as data.
It checks selected direct stack writes, register retention and copy sites
and assumes the ordinary SysV calling convention and memcpy contract.

The checker rejects 28 one-instruction mutations after re-decoding the
edited bytes and seven single-byte table or literal mutations. Each
must fail at the expected witness before a clean replay. The two-limb
model agrees with a separate integer expression on 728 synthetic cases.
Ten presence combinations and ten explicit quantity examples include
cap 40 and priority 3 with absent, zero, 10, 38, 40 and 41 bases, plus
a carry to bit 64 and the u128 maximum. These are static checks and
synthetic expectations. No node execution or live observations were used.

## Limits

The evidence applies to admitted, successfully projected rows. It does
not establish whether every hypothetical input can occur. In particular
the below-base case tests constructor behavior only. It assumes the
intervening size and projection helpers preserve the block prefix on
these paths. The checks do not prove arbitrary aliases, every branch,
other tag layouts or every formatter helper. A stored `RpcBlock` with
a u64 base can represent a present zero but cannot distinguish an absent
base. A transaction with no corresponding stored block is outside the
ordinary success evidence. No new byte coverage, complete method parity
or whole-node equivalence is claimed.

## Rust integration and replay

The [handler](../../../src/evm-rpc/src/handlers.rs) emits both caps from
`Some(DynamicFee)` and retains the single inner price for fixed-price
rows. The [node view](../../../src/hl-node/src/http_server/evm_rpc_views.rs)
projects the stored row through its existing conversion into the same
formatter. Full blocks and indexed hits pass the selected header base.
The single-hash lookup uses the base of a matching stored block. With no
matching block it passes absence, an assumption for that source-only case.
The [second-row check](../RE-011-node115-i11361-system-fee-projection/)
supports using each system item's cap. The prebuilt system fallback
applies the same rule. Native admission of these fallback inputs remains
open. The source schema still omits other transaction fields, and the
stored conversion copies the input buffer.

[Integration log](integration.log) includes Rust test output from the first
`running` line in each run, with checkout paths replaced by `<root>`. The
earlier controls on `a03e2f2700bdbce9edd87a931df41416996bbc6d` exposed
missing zero limits, a stale stored price and disagreement between
the two block projections. Seven restored-state tests passed after
integration. The final offline RPC run at source base
`f3a22efe1cad1572e33636ffed702d9aac77f43c` passed all 140 tests.
The request matrix covers six shapes across nine routes, including two
hash-only views. Separate cases check price arithmetic, receipt divergence
and distinct fee inputs on a second system row. These are tests of
independently written Rust with synthetic state, without a live server.

With the repository dependencies available offline, run from the root
with Rust 1.95.0 and the native development libraries for the node tests.
The node run used OpenSSL 3 and a local static RocksDB 8.1.1 archive
built with the C++ cstdint header included for three translation units.
No vendor sources were changed.

```sh
export CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0
cargo +1.95.0 test --offline --locked -j1 --manifest-path src/evm-rpc/Cargo.toml --target-dir work/i11361-feecaps-target
cargo +1.95.0 test --offline --locked -j1 --manifest-path src/hl-node/Cargo.toml --target-dir work/i11361-uncles-node --lib restored_
```
