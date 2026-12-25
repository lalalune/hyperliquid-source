RE-006: node #115 four-address link, three unmatched same-extent candidates
===========================================================================

- Component ID: `assets` (lead owner from `RE-001-node115-function-owners/owners.tsv.gz`, rule
  `inlined-location`; the three functions were allocated to the orderbook part list p02, task RE-006, issue 3915)
- Target: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: can `0x55c1110`, `0x2c51ab0` and `0x55c1580` (1132 B each, complete `.eh_frame` FDEs) be
  rebuilt from source at their exact extent?
- Claim status: observation (byte comparison). Names, types and field meanings are inferences. No gate is
  requested. **These are partial results: each window is an unmatched same-extent candidate.**

## Result

**3 windows / 3396 B, same length and same 52 relocation bytes per window, 3244 B raw-equal; 5 bytes per
window (15 in all) differ outside relocations.** The windows count as comparisons, not matches.

| Target FDE | Size | Layout | Called from | Raw-equal | Bytes differing outside relocations |
|---|---:|---|---|---:|---|
| `0x2c51ab0` | 1132 | M (second copy) | `0x2913ac8` | 1080 | 13, 645, 699, 706, 708 |
| `0x55c1110` | 1132 | M: registry `+0x968`, EVM state `+0x1108` | `0x50d42af` | 1082 | 13, 645, 699, 706, 708 |
| `0x55c1580` | 1132 | L: registry `+0x14d8`, EVM state `+0x1c78` | `0x50d389f` | 1082 | 13, 645, 699, 706, 708 |

`0x55c1110` and `0x2c51ab0` are identical in #115 outside relocations and are compared with one compiled
body; `0x55c1580` differs from them only in the two field offsets above (`offline.log` has the
instruction diffs). The residual is the same in all three:

1. frame size: `sub rsp,0x1b8` / `add rsp,0x1b8` in #115, `0x198` in the rebuild (offsets 13 and 645).
   No stack offset that the code touches differs, so #115 carries 0x20 more unreferenced frame.
2. the Entry tag test after `L1Map::entry`: #115 `cmp BYTE PTR [rsp+0xc0],0x0; je vacant`, the rebuild
   `cmp DWORD PTR [rsp+0xc0],0x1; jne vacant` (offsets 699-708).

## Recovered semantics (inference)

`fn link4(ex: &mut Ex, act: &Act { version: u64, a, b, c, d: [u8; 20] }) -> Result<(), L1Err>`:
version != 0 -> `0x101`; a == b -> `0x166`; `check(ex, a, false)?; check(ex, b, true)?` (`0x55cdd30`
for M, `0x55cd8a0` for L, out-of-line pair validation, here stand-ins); the owner of the first slot of the
Vec at `+0xa8` (`Option<[u8;20]>` at `+0x12c`) must exist (`0x167`) and differ from d (`0x168`); the
account of c in the EVM state must have no code (`code_hash.unwrap_or(KECCAK_EMPTY) == KECCAK_EMPTY`, else
`0x169`) and c must not be in the registry (`get_index_of`, else `0x169`); then
`ex.links (L1Map<u64, Link> at +0x398).entry(0)`: vacant -> insert `Link { a, b, c, d, done: false, two empty
L1Maps, n: 0 }`; occupied -> d and c must equal the stored ones (`0x168` / `0x169`), then a and b are
replaced. The callees are the base `L1Map` entry instance `0x4dc31d0` (already registered under
foundation), `OccupiedEntry::get_mut` `0x4da8da0`, `VacantEntry::insert_entry` `0x4da8390` and
`OccupiedEntry::into_mut` `0x4da8e10`.

## Source

`harness/` is a copy of the `RE-006-node115-orderbook-perp-order-quote` harness plus `l1/src/link4.rs`
(macro body and layout M), `l1/src/link4l.rs` (layout L in its own module), `l1/src/link4map.rs` (the
L1Map entry API; `entry` is the body of `src/node115-base/src/l1_map.rs`), `l1/src/link4reg.rs`
(registry stand-in) and the `ext` crate `send.rs` / `err.rs` stand-ins for the EVM account lookup.
Callees are stand-ins; only the three link bodies are compared.

## Levers

- The registry key must be a local in its own block (`{ let k = act.c; if get_index_of(&ex.reg, &k)... }`).
  The temporary `&{ act.c }` schedules `lea rdi,[rbx+0x968]` before the key copy (negative control in
  `offline.log`). A `let k` living to the end of the function fixes the frame size and the Entry tag test
  but moves the key to its own slot at `rsp+0x150` (9 B longer body; scratch build, not logged).
- `Link` is declared without `repr(C)` in the order a, b, c, d, done, m1, n, m2; rustc puts the maps first.
- L1Map methods are `pub(crate)` (`pub` gives GOT calls); `check` must not read `ex` fields.
- Layout L must be in its own module: in the same module as layout M the eager `0x167` error is built and
  dropped out of line (1153 B; scratch build, not logged).
- Tried in scratch builds without closing the residual: match arm order, `if let` / `let else`, binding the
  entry first, `match { .. }`, Link built before the match or with `..Default::default()`, field init
  orders, named code-hash or account locals, `owner` by value, `insert_entry` + `into_mut` spelled out, the
  verbatim base `entry` body instead of a stand-in.

## Reproduce

```sh
(cd research/work-items/RE-006-node115-orderbook-link4/harness && cargo +1.95.0 fetch --locked)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-006-node115-orderbook-link4/census.py --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_orderbook_link4_115 -v
(cd research/work-items/RE-006-node115-orderbook-link4 && sha256sum -c MANIFEST.sha256)
```

Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, the profile of the ws-thinlto packet (`opt-level = 3`,
`overflow-checks = true`, `lto = "thin"`, `codegen-units = 256` for `l1`, tikv-jemallocator 0.6.0).
Registered in `research/byte-windows/fp-assets.json` by `register.py`; `offline.log` holds the commands
and outputs behind every number here, including the negative control.
