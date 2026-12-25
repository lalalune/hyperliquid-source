# RE-006: node #115 perp-book order quote, rebuilt with the workspace ThinLTO + jemalloc profile

- Component ID: `orderbook` (acceptance issue 3915, task RE-006)
- Target: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: are `0x556c460` and `0x556c920` (378 B each, shape `cdd2ef807d`) the perp-book
  counterparts of the spot order quote `0x556c5e0` / `0x556c780` of
  `RE-006-node115-orderbook-ws-thinlto`, and can they be rebuilt at their exact `.eh_frame` extent?
- Claim status: observation (byte comparison) for the two windows; names, types and field meanings
  are inferences. No gate is requested and `identity` stays open.

## Result

**2 windows / 756 B, complete FDEs, 0 non-relocation differences, 718 B raw-equal** (359 B each).
Both are first-party. The two compiled bodies are byte-identical (one body in `bodies.bin`); they
differ only in where their relocations point.

| Target FDE | Size | Exchange layout | Book lookup (target callee) | Quote callee | Called from |
|---|---:|---|---|---|---|
| `0x556c460` | 378 | `L` (perp dexes at `+0x4630`) | `0x5b03a10` | `0x57ccf00` | `0x58646e6` |
| `0x556c920` | 378 | `M` (perp dexes at `+0x3ac0`) | `0x5b03ae0` | `0x57ccb40` | `0x5863386` |

## Recovered semantics

`fn(ex, side: u32, asset: usize, user: &[u8; 20], oid: u64) -> u64`, the same body as the spot
quote except that the book comes from an out-of-line two-level perp lookup instead of `ex.spot[asset]`:
`perp_dexes.get(asset / 10_000).ok_or(UnknownPdi).unwrap().books[asset % 10_000]`. That lookup is
`0x5b03a10` / `0x5b03ae0`, already registered by `RE-007-node115-dex-registry-logic-byte-matches`
(`dex_ex_perp4630_book_idx_198` and its `3ac0` twin). The `perp_book.rs` helpers here rebuild to
198 B bodies that also qualify against them (`offline.log`); they are not registered again.
Then order id to entry index (`0x4ef4010`), entry value, slab slot (stride 0x110, tag 2 vacant),
owner compare (`+0xf8`, 20 B), and the quote callee with `limit_px` (`+0xb0`) and `sz` (`+0xe0`);
a missing order, another owner or an error (dropped by `0x5630000`) gives 0.

## Source

`harness/` is a copy of the `RE-006-node115-orderbook-ws-thinlto` harness with three additions:
`l1/src/perp_book.rs` (the two lookups), the `perp_order_quote!` instances at the end of
`l1/src/order_quote.rs`, and two placeholder quote callees (`pquote_l`, `pquote_m`) in
`l1/src/margin.rs`; `anchor_all` keeps the two new functions alive. The four spot quote windows of
the ws-thinlto packet still qualify when built from this copy (`offline.log`).

## Levers

- The lookup must be `pub(crate)`. As a `pub` function of the `l1` rlib it is exported and called
  through the GOT (`call [rip+x]`, 6 B), giving a 379 B body; the target uses a direct `call`.

## Reproduce

```sh
(cd research/work-items/RE-006-node115-orderbook-perp-order-quote/harness && cargo +1.95.0 fetch --locked)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-006-node115-orderbook-perp-order-quote/census.py --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_orderbook_perp_order_quote_115 -v
(cd research/work-items/RE-006-node115-orderbook-perp-order-quote && sha256sum -c MANIFEST.sha256)
```

Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, the profile of the ws-thinlto packet
(`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 256` for `l1`,
tikv-jemallocator 0.6.0). Registered in `research/byte-windows/fp-orderbook.json` by `register.py`. `offline.log` holds the
commands and outputs behind every number here, including the `pub` negative control; `compare.py`
is the comparison it uses for functions outside the packet (same `census.qualify` rule).

## Unknowns

- The real quote callees `0x57ccf00` / `0x57ccb40` (957 B) are not reconstructed; the harness
  callees are call-boundary placeholders with the same signature.
- Source text that reproduces a body is not unique; the devices above are not recovered source.
