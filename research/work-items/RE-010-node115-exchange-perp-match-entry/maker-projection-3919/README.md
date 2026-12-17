# RE-010 #3919 · Keep the placement builder through ordinary perpetual matching

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Exchange and orderbook probe base `dde8ef3251c10e71e7771f49343de0c278dfda91`.
The [probe](../maker-builder-3919/projection.rs) compared each candidate
with the same order without a builder. [Offline output](offline.log) shows
both fee 0 and 13 collapsed at entry and request before the patch. Both
are distinct afterwards. The one-lot control differs throughout.

## Static evidence and inference

[Raw excerpts and hashes](static.log) use ELF VAs. Replayed
`b5b57795377e316c3e830fb09edaedfb79bb4efd` (now
[on main](../maker-builder-3919/static.log)), lifetime revision
`af873b860e187da173e923752f9a2b60fb180112` and
[limit inputs](../limit-inputs-3919/static.log) with identical outputs.

* 0x23ea640 loads the share count. Zero selects pointer 8 at 0x23ea6e8.
  Otherwise 0x23ea691 copies count × 32 bytes. The 0x23ea7b6 sequence
  stores the descriptor at +0x58 relative to rsp+0x2b0. After the two
  rest copies, 0x23ee0c9..0x23ee101 move lanes starting at +0x808
  to +0x948, order +0x78. Both 0x23cd507 and 0x23cd5a6 copy 0x110
  bytes. Shifting the builder offset by eight loses all 56 positions.
* 0x23f5664 tests the maker slot +0x78 against 2^63. The taker test
  at 0x23f5752 uses its own descriptor +0x10. The calls at 0x23f56e0
  and 0x23f57c5 precede the respective limits. This supports passing
  each optional descriptor to the book risk oracle. The Rust projection
  owns recipient, fee and ordered shares through PerpBookOrder,
  InsertOrderRequest and OrderRecord. It models no native ABI.
* 0x25da414 writes the remaining size at +0xe0. Nonzero at 0x23ed5d3
  skips this removal. 0x23cf9e7 saves the slot tail before vacancy.
  Tests cover a partial fill followed by cancellation, zero and absent
  replacements, and a crossing remainder becoming the next maker.

## Offline reproduction

From the root with cached dependencies and the lifetime commit available,
run the diagnostic on the base and with this patch. The clone permits
the same probe to inspect both values after the entry loses Copy.

```sh
p=research/work-items/RE-010-node115-exchange-perp-match-entry
w=work/projection3919
mkdir -p "$w"
make index fde-index
git archive af873b860e187da173e923752f9a2b60fb180112 "$p/maker-lifetime-3919" | tar -x -C "$w" --strip-components=3
for s in "$p/maker-builder-3919/probe.py" "$w/maker-lifetime-3919/trace.py" "$p/limit-inputs-3919/probe.py"; do
  t=$w/$(basename "$(dirname "$s")").log
  python3 -B "$s" >"$t" && cmp "$t" "$(dirname "$s")/static.log"
done
git rev-parse HEAD
cargo +stable -V
rustc +stable -V
sha256sum artifacts/node/115/hl-node
export CARGO_TARGET_DIR=$PWD/work/maker3919/target
cargo +stable test --offline --locked --manifest-path src/exchange/Cargo.toml --test trading --test perp_match_size -- --test-threads=1
sed 's/(entry, entry.pending.as_book_request())/(entry.clone(), entry.pending.as_book_request())/' "$p/maker-builder-3919/projection.rs" >"$w/projection.rs"
cat src/exchange/tests/trading.rs "$w/projection.rs" >"$w/check.rs"
deps=$CARGO_TARGET_DIR/debug/deps
rustc +stable --edition=2021 --test "$w/check.rs" -L dependency="$deps" --extern exchange="$(echo "$deps"/libexchange-*.rlib)" -o "$w/check"
"$w/check" --exact builder_projection --nocapture
export CARGO_TARGET_DIR=$PWD/$w/target
for c in node115-orderbook exchange; do
  cargo +stable test --locked --offline --manifest-path src/$c/Cargo.toml
done
cargo +stable check --tests --locked --offline --manifest-path src/hl-node/Cargo.toml
```

Final base `d39da64756c7b1405ebca63d0efa3fc9fc99e51b` left all three
crates unchanged. The suites and caller check were repeated there.
39 orderbook and 172 exchange tests passed on stable 1.97.1. The node
callers compiled. Dependency and unused import warnings remain. For the
negative control only, inserting `.filter(|b| b.fee != 0)` before
`.map` on request.builder in perp_order_ids.rs failed
`cargo +stable test --locked --offline --manifest-path src/exchange/Cargo.toml --test trading placement_builder_survives_reservation_partial_fill_and_cancel -- --exact`.
The filter was removed.

The preapproved IOC cannot rest. Modify, trigger and TWAP inputs have
no builder field. Their existing callers supply absence. The local
OrderRow has no builder lane and perp_ledger::batch rejects builder
orders. Persistence of builder orders is unresolved. Historical standalone
Rust fixtures with old struct literals need their original revisions.
No wire, fill-event or journal layout change, target execution, compiled
comparison, normalization or gate claim. Next connect the verified
per-role quote to trade limits, including DEX scale and account context.
