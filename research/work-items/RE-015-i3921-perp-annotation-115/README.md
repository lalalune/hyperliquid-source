# RE-015 #3921: what node #115 answers for a perpAnnotation request

- Component ID: RE-015 `info-api` ([#3921](https://github.com/lalalune/hyperliquid-source/issues/3921)), behavior gate.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: based on `origin/main` at `79cd8116af`, which includes
  `RE-015-i3921-dex-refusal-115` and `RE-015-i3921-margin-table-refusal-115`; this packet reuses
  their machine and the error reply. No reference source for the node code.
- Claim status: observation for the query results, the reply status and body bytes, and the
  outer future's forwarding (interpreted from #115 by `replay.py`); observation from static
  anchors for the future chain and the service's result test; observation for the info-api
  comparison. The store rows are a model (see limits).
- Scope included: request 43 (`perpAnnotation`) from the service arm `0x29758cf` to the query
  `0x297bfa0` (1,160 B, FDE `0x297bfa0..0x297c428`) and its callees: the char searcher
  `0x43cd290`, `PerpDexs::get_by_name` `0x446af70`, `PerpDex::parse_perp` `0x421a8b0`, the
  VecDeque search `0x24ca3d0`, the annotation clone `0x2f04f70`; the outer future `0x297d420`
  (vtable `0x64432f0`), its inner future `0x297abc0` (vtable `0x6442b20`), the span wrapper
  `0x29b1360` and the closure `0x2a48550`; the reply selector `0x2f00c30` on each accepted
  result. info-api change: `perp_coin_refused`, `InfoStateSnapshot::perp_dex_coins` and the
  `perpAnnotation` arm of `handler.rs`.
- Scope excluded: how the annotation store is filled (`setPerpAnnotation`, covered by
  `RE-010-node115-exchange-annotation`), the handler after service tag 0x39 (read in
  `RE-015-i3921-dex-refusal-115`), byte identity, and every progress gate. No byte window is
  registered.

## Why

The dex-refusal packet named `perpAnnotation` (`0x297bfa0`, "uses the same lookup on a coin
name") as its next question. info-api answered every `perpAnnotation` request 200, with the
annotation stored under the coin string or `null`, for any coin.

## Reproduce

From the repository root, Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0:

```sh
p=research/work-items/RE-015-i3921-perp-annotation-115
python3 "$p/verify.py"      # re-runs replay.py from #115 (about 5 s), then the info-api test
bash "$p/controls.sh"       # five source faults, each must fail the test
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`replay.py` runs code from the pinned ELF through `tools/x86_115.py` with the machine, allocator
and registry model of `RE-015-i3921-dex-refusal-115/replay.py` (imported); the ELF is read as data
and never executed. Served: jemalloc `malloc`/`realloc`/`sdallocx`, libc `mem*` and `bcmp`. The
panic entry `core::result::unwrap_failed` (GOT `0x64df6a0`) is a recording stub. In the poll
part only, the inner future's poll `0x297abc0` and destructor `0x29e1380` are recording stubs.
Every coin String must be freed exactly once with its capacity, and the cloned annotation must
be consumed by the reply. Its stdout is `observations.txt`; it writes `vectors.tsv` (20 rows).

## Evidence

All addresses are static VAs; instruction bytes are in `observations.txt`.

1. Query `0x297bfa0`, interpreted on four 0x510-byte registry rows: main (no name; perps BTC,
   ETH, SOL), `abc` (abc:FOO, abc:BAR, abc:x:y), `xyz` (xyz:QQ), a further unnamed row; each row's
   perp names at row +8/+0x10 (0x20-byte entries) and its index at row +0x50, read by
   `0x421a8b0`. The annotation store has four 0x200-byte rows at state +0x4638 (count +0x4640):
   row 0 a VecDeque {0, 2} whose ring wraps (cap 3, head 2; 0x78-byte elements, key u64 at +0),
   row 1 a height-1 B-tree {10000, 10001} (word +0x1e0 = i64::MIN, root +0x1e8, height +0x1f0;
   node values 0x70 B from +0, keys u64 from +0x4d8, len u16 +0x532, edges +0x538), row 2 a
   B-tree without root, row 3 an empty VecDeque. The rule read from the run:
   - a coin of 101 bytes or more: `Err 0x158` with the length (`cmp $0x65; jae` at `0x297bfbf`),
     before any lookup;
   - the DEX name is the coin's bytes before the first `:` (CharSearcher `0x43cd290` with needle
     `0x3a0000003a`), or the empty name if there is none (`cmovne` at `0x297c029`/`0x297c03e`); a
     name `get_by_name` refuses: `Err 0x156` (`BTC:`, `nope:BTC`, `ABC:FOO`);
   - the whole coin, prefix included, must equal a perp name of that DEX (`0x421a8b0`), else
     `Err 0x68` carrying an owned copy of the coin (`FOO`, `abc:BTC`, `:BTC`, `xyz`, the empty
     coin, `abc:`, 100-byte coins);
   - otherwise the asset `10000 * index + i` selects store row `asset / 10000` (a row beyond the
     store count panics through `unwrap_failed`, message length 43), the map is searched by
     asset, and the result is `Ok(Some(clone))` or `Ok(None)` (word 8 = i64::MIN).
   `abc:x:y` is accepted in DEX `abc` (first `:`), so the split is not at the last `:`. 20 coins:
   4 `Ok(Some)`, 3 `Ok(None)`, 13 refused (8 `0x68`, 3 `0x156`, 2 `0x158`); all equal `model()`.
2. Each `Ok` result's 0x60 payload bytes (result +8) are passed to the reply selector
   `0x2f00c30` with tag 0x2d, as the service stores them (`0x2975623`, `0x2975c0c`, `0x2975c0f`).
   The selector, run from #115 bytes, answers 200 with the JSON bodies in `vectors.tsv`
   (`{"category":...,"description":...,"displayName":...,"keywords":[...]}`, `keywords` left out
   when empty, `displayName` left out when absent, `null` for `None`).
3. Outer future `0x297d420`, first poll: it moves the 0x30-byte request into a 0x38-byte box
   (inner vtable `0x6442b20`), polls it, and for an inner result `Ok`, `Err 0x68` or `Err 0x156`
   the 0x70 output bytes equal the inner result, the box is dropped and freed, state byte 1;
   for Pending it answers Pending (0x1a3), keeps the box, state 3. Unlike `marginTable`, the
   outer future has no length check of its own; the bound is the query's.
4. Chain and service (static anchors and RELATIVE relocations): the service arm boxes the future
   with `0x297cbc0` and vtable `0x64432f0` (poll `0x297d420`) and polls it at `0x2974493`; a ready
   result goes to `0x297559f`, where tag 0x1a2 gives reply tag 0x2d and any other tag the error
   join (`0x2975650` -> `0x29754e4`, output tag 0x39 at `0x29754f8`). `0x297abc0` calls the span
   wrapper `0x29b1360`, which calls the closure `0x2a48550` with its own output on both paths
   (`0x29b13eb`, `0x29b1b8c`); the closure calls `0x297bfa0` with the state pointer from +0xb00
   (`0x2a486f4`, `0x2a48aec`) and copies the result out (`0x2a48a3c`). From tag 0x39 the handler
   answers status 500 with body `null` (`RE-015-i3921-dex-refusal-115`, evidence 3-4; the error
   reply is re-run here).

So every refusal (0x158, 0x156, 0x68) is answered 500 `null`; a registered coin is answered 200
with its annotation or `null`.

## Comparison with info-api

`src/info-api/tests/perp_annotation_115.rs` reads `vectors.tsv` and posts each coin to
`InfoApiServer` with the same registry in info-api terms (`perp_dexs = ["", "abc", "xyz"]`,
`perp_universe` = BTC, ETH, SOL, the new `perp_dex_coins` for `abc` and `xyz`, the same four
annotations stored under their coins): status and body equal the #115 status and body bytes on
20/20 vectors. Before this change the 13 refused vectors were answered 200 (`null`). A second
test checks the bound with registered 100- and 101-byte coins and that a coin listed for an
unregistered DEX is refused.

Two existing assertions changed: `zero_placeholder_type_chain_height_responses_across_all_55_variants`
posts `perpAnnotation` for `BTC` on an empty state, which registers no coin (now 500), and
`all_32_extended_variants_emit_node115_wire_schemas` registers BTC and ETH in its fixture, reads
`null` for the registered ETH and checks that the unregistered `NOPE` is refused (was 200 `null`).

Mutation controls: `replay.py` re-runs with seven patched query instructions (coin bound,
separator byte, DEX-name pointer select, parse result branch, B-tree hit branch, VecDeque search
result branch, asset divisor) and one in the outer poll (Pending compare); each changes the
vectors or fails the run (`observations.txt`). `controls.sh` applies five source faults (no
refusal, bound 101, split at the last `:`, compare without the DEX prefix, main-DEX coins not
checked); each fails the test.

## Unknown and limits

- The store rows are modelled with index = registry row index; in the node the row index is the
  registry row's +0x50 word (`0x421a8b0` multiplies it by 10,000), and the store is assumed to
  hold a row for every DEX (otherwise the query panics, as recorded). info-api keys annotations
  by coin string, which is equivalent while coin names are unique per DEX.
- info-api has no per-DEX registry rows; `perp_dex_coins` lists HIP-3 coins by DEX name and the
  main DEX's coins are `perp_universe` names. Delisted perps stay in the registry's name list in
  this model; whether a delisted coin is still answered is not traced here.
- Only the first poll of `0x297d420` is interpreted.
- No gate change requested.

Next question: `perpConciseAnnotations` (`0x2cfa1e0`) and `perpCategories` (`0x2cf9fd0`) walk the
same store and registry; compare their row order and the coin names they write with info-api's
coin-keyed maps.
