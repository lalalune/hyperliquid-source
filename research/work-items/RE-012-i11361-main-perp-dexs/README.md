# RE-012 · #11361 · Main clearinghouse in perpDexs

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

A configured local exchange has one Main clearinghouse. Its successful
`perpDexs` response is HTTP 200 with the six bytes `[null]`. The number of
markets inside that clearinghouse makes no difference.

## Static evidence

`observations.txt` records link-time addresses, FDE bounds and hashes, raw
instruction bytes, selected operands and dispatch targets. No masks are used.

1. The label table at `0x643a9e0` has `perpDexs` at index 35. Following
   RE-015-node115-info-api-query-map, the request jump table at `0x600060`
   takes arm 35 to `0x29759c9`, with resume state 39. The two vtable poll
   slots resolve to `0x297f3b0` and `0x29782b0`. Both calls to the timed
   closure in `0x29b7d70` reach `0x2a48e80`.
2. Both paths load the array at state +0x1338 and its count at +0x1340,
   bound the input with stride 0x510 and allocate 0x110 bytes per output
   row. Each calls `0x294b8d0`. At `0x294b988` the collector compares the
   word at row +0x378 with the minimum signed 64-bit value. Equality puts
   that same word at the head of the output row. The copy at `0x294b960`
   resolves to memcpy. The row is counted even on the equality path.
   Other rows take a separate metadata path through `0x2f14cd0`.
3. An independent MessagePack path names this value. The loop in
   `0x226cbc0` visits 0x510-byte rows and calls `0x274fba0`, which passes
   row +0x378 to `0x282fca0`. That routine can write the key `moh` and
   tail-calls `0x2bc2700`. The equal arm there writes the literal `Main`.
   The other arm writes `Hip3`. This agrees with the clearinghouse
   discriminator recovered in RE-010-i3920-dex-registry-rebuild-validator-state.
4. At `0x29745e6` a ready result gets tag 37. The response table at
   `0x642598` uses tag minus two, selecting `0x2f00d56`. The call there
   reaches `0x2ef5530`, which delegates to `0x2eb4e10`. This writer emits
   a left bracket. The signed subtraction of the first word from zero
   overflows exactly for the Main sentinel, so the branch at `0x2eb4e4d`
   falls through to the literal `null`. Length one goes directly to the
   closing bracket. Other lengths use the 0x110-byte output stride.
   `0x2ef5818` writes status 200.

## Local support and limits

`PerpLedger::with_exchange` in `src/hl-node/src/perp_ledger.rs` registers
all configured markets in a single `DexMetadata::Main` at PDI zero. The
HTTP handler relies on that invariant without constructing a mutable
exchange on every read. The test independently runs that conversion on a
copy for one through three markets and checks the registry, the exact
response and an unchanged engine root. The empty ledger cannot establish
a configured exchange, so the existing 500 response remains before loading
and after clearing the markets. This is a local availability condition.

A future ledger supporting named DEXs needs an expanded guard and the
HIP-3 row writer. This packet makes no claim about that output, native
empty-state availability, allocator failures, timing, all error paths or
machine-code equivalence. No captured artifact ran. No acceptance gate
or registered byte total changes.

## Offline replay

From the repository root with Python 3.12.3, Capstone 5.0.7 and rustc
1.95.0 on Linux x86-64, use the following checks. The Rust tests run the
independent reconstruction. The request and state integration tests use
local loopback only.

```sh
set -eu
p=research/work-items/RE-012-i11361-main-perp-dexs
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" | diff -u "$p/observations.txt" -
CARGO_BUILD_JOBS=2 cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml \
    --lib --test info_request --test info_state --test margin_table
```

The static replay checks nine altered instructions in memory. It rejects
changes to the source stride, metadata field, Main discriminator, copy
edge, output stride, variant label, first null, single-row count or status.
The unaffected artifact is verified by full SHA-256 before decoding.
