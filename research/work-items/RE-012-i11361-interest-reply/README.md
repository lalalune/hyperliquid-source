# RE-012 · #11361 and #3921 · Daily interest projection

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `6061ffc21d0130ab6d19dd4ffef4dbf2262097d4`.

The [previous reply packet](../RE-015-i3921-info-reply-bytes-115/)
established the date and amount writers but supplied their inputs
already converted. It left open which days the reader at `0x2a37270`
returns. The Rust fixture likewise supplied five preformatted values.
This packet traces the selected token's stored integer balances,
binary64 rate, activity and day keys through the projection and writer.

## Observations

Both calls at `0x29c9baa` and `0x29ca34e` reach `0x2a37270`. With
the synthetic token at index 1, the reader looks up the token in the
map at exchange +0x398. Ring entries are 168 bytes with an eight-byte
key followed by a 160-byte record. The history starts at record +0x20,
consistent with the [checkpoint map evidence](../RE-009-i3923-abci-aqav2-map-fields/).
A missing record produces `null`. A present empty history produces `[]`.
Both the timed and untimed collection sites (`0x2a37c85` and
`0x2a37bee`) call `0x2cfd240`.

- The projector at `0x2343d20` visits both slices of a wrapped ring or
  advances the tree iterator at `0x238fbd0`. In the ring each 40-byte row
  carries a packed four-byte date at +0 and the value at +8. Tree keys
  and values have strides 4 and 32. These agree with the prior
  [history writer](../RE-012-info-interest-history-115/).
- At value offsets +0 and +16 the unsigned 64-bit supply and interest
  are converted to binary64 and divided by the same unit. The rate at
  +8 and activity at +24 are copied. Both the first and subsequent
  rows use byte +0x49 of the selected 0x158-byte metadata row. The
  [spot layout](../RE-004-i3908-quote-token-enable-arm/) identifies
  this byte as wei precision.
- All 256 binary64 words at `0x7cab68` match iterative multiplication
  by ten. At precision 25, supply 1,500,000,000,000,000 renders as
  `"0.0000000002"`. A denominator constructed from the literal `1e25`
  gives `"0.0000000001"` in the Rust control.
- At lengths 20 and 21 the traces use `0x26d1de0` and `0x4f3f910`
  respectively. Keys sort as signed dates. The pass at `0x231a4c0`
  keeps the last value of an equal day in both duplicate controls.
  Through 64 distinct days the destination is a ring. At 65 the
  builder at `0x23a8620` produces a tree. The reverse wrapped ring,
  two-level tree and 66-row duplicate case emit identical 65-day
  arrays, with both active and inactive days. Sorting and duplicate
  probes include synthetic inputs outside normal unique-map invariants.

## Implementation and checks

`src/info-api/src/response/extended.rs` now projects typed days and
wei precision into the existing display rows. A Rust ordered map
models chronological order and replacement. The writer still uses
the supplied row order. The example in `extended_variants_and_router.rs`
uses integer inputs for the same displayed March 9, 2024 reply.
`aqav2_interest_days_115.rs` compares complete response bytes.

`projection.py` reuses the offline selector interpreter and allocator
from the previous reply packet. It passes the returned map and all
its live allocations directly to selector slot 53. Each of the 15
positive traces or absence cases and five one-bit controls records
the full JSON in `bodies.tsv`. The controls change the first or later
precision offset, the rate or interest offset, or the insertion-sort
branch. Each changes the emitted bytes. `projection.log` includes the
FDE digests, direct call sites, projection and writer step counts and
output digests. No comparison masks are applied.

Use Python 3.12.3 and Rust 1.95.0 from the repository root.

```sh
p=research/work-items/RE-012-i11361-interest-reply
d=$(mktemp -d)
python3 -B "$p"/projection.py >"$d"/bodies.tsv 2>"$d"/projection.log
cmp "$d"/bodies.tsv "$p"/bodies.tsv
cmp "$d"/projection.log "$p"/projection.log
sha256sum -c "$p"/MANIFEST.sha256
cargo +1.95.0 test --locked --offline --manifest-path src/info-api/Cargo.toml --test aqav2_interest_days_115
cargo +1.95.0 test --locked --offline --manifest-path src/info-api/Cargo.toml
```

The target is read only as ELF data. Calls to the allocator, byte
copy/fill routines and monotonic clock use synthetic values. As in
the [annotation replay](../RE-015-i3921-token-annotation-115/), two
local interpreter cases handle 32-bit integer-to-double conversion
and an uncontended lock release. No captured executable or socket
was used. The fixtures do not establish live history production,
retention, arbitrary token eligibility, concurrency, synchronized
state, byte-equivalent builds or a full node.
