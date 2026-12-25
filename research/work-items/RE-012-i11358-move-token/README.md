# RE-012-i11358-move-token: what #115's `move_token` `0x2a83ef0` does

- Component ID: RE-012 `hl-node` integrated node ([#11358](https://github.com/lalalune/hyperliquid-source/issues/11358)), action execution.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: based on `origin/main` `91a8248b5e`. There is no reference source for the node.
- Claim status: the interpreted behaviour in `observations.txt` and `vectors.tsv` is observed. Field names come from
  the Clearinghouse serializer
  ([RE-008-clearinghouse-fields-115](../RE-008-clearinghouse-fields-115/README.md)). Labels marked as inferred are inferences.
- Scope included: `0x2a83ef0` (FDE `0x2a83ef0..0x2a8498e`) from entry to return. These callees also run from
  their own bytes: the vault ring search `0x24cd450`, the spot-user lookup `0x4716cc0` (with zero or one user), the
  token ring search `0x45584b0` and the undo `0x2a83e50`.
- Scope excluded: the bodies of the leg `0x2a82ea0`, the withdrawable amount `0x447c3b0`, the counter map
  (`0x2b6e540`/`0x26f7eb0`/`0x26f6ff0`), the saturation report `0x4524e40` and the once-cell initialiser `0x5c87d50`,
  all of which are hooks. Also excluded: spot users maps with two or more users (hashed path `0x4717440`), every
  byte window and every progress gate.

## Question

[RE-012-i11358-abstraction-pass-unified](../RE-012-i11358-abstraction-pass-unified/README.md) found that the
class setter's mode-3 pass calls `0x2a83ef0(out, exchange, account, collateral, 1, dex, None, None)` for each perpetual
DEX. It left the callee open. What does `0x2a83ef0` move, and when? Earlier packets read the twin `0x5580d10`/`0x55806e0`
only statically ([RE-007-node115-collateral-move](../RE-007-node115-collateral-move/README.md),
[RE-008-move-token-leg-115](../RE-008-move-token-leg-115/README.md)). None of them ran the exchange-layout body.

## Observations

Arguments: RDI out (0x70-byte `Result<u64, L1Error>`, Ok tag `0x1a2`), RSI exchange, RDX account (20 bytes), RCX token,
R8/R9 source `Option<dex>`, stack destination `Option<dex>` and requested amount `Option<u64>`. `None` is spot.

1. The function increments two counters, each saturating at `u64::MAX`: exchange `+0xab0`, and `+0x38` of the
   account's entry in the map at `+0x9b0` (from `or_default`).
2. If the source equals the destination, the result is Ok(0). This covers spot to spot.
3. The function looks the account up in the vault map at `+0xa18`. That map is a sorted ring (`0x24cd450`, where
   Ok means found) or, when the first word is `i64::MIN`, a B-tree with 20-byte keys at node `+0x7f0` that is
   searched inline. If the account is a vault, the result is Ok(0).
4. The destination DEX gets a headroom when `moh` (`+0x378`) is present. The word `+0x488` must be non-negative,
   otherwise the unwrap panics at `qtys/mod.rs:847:1`. The headroom is `max(0, limit - total_net_deposit (+0x4a8))`.
   The subtraction saturates, and on overflow it reports `impl_ntl.rs:70:1`. A destination index that is out of
   range panics at `clearinghouses.rs:11:29`. This check comes before any check of the source.
5. The source gives:
   - Source DEX: an out-of-range index panics. If its collateral (`+0x58`) is not the token, the function builds
     the error "token mismatch", drops it, and returns Ok(0). Otherwise the amount is
     `max(0, 0x447c3b0(dex, account, 4, max_withdraw_leverage +0x509))`.
   - Spot: the account's row for the token comes from `0x4716cc0` (`+0x3f0`), then from the ring `0x45584b0` or an
     inline B-tree. The amount is `(total - hold) / 100`. A missing user or row counts as (0, 0). When total < hold,
     the function reports `impl_wei.rs:6:1` and the amount is 0.
6. Amount moved = `min(headroom, source)` (or just source when there is no headroom). Then `min(requested, ...)`.
   Zero gives Ok(0).
7. If the source is a DEX, the function runs leg `0x2a82ea0(dex, account, 1, amount)`. On failure it returns
   `0x17d` "move_token to_spot: {err}".
8. If the destination is a DEX and its collateral is not the token, the function returns `0x17d`
   "token mismatch". It does not undo the first leg. Otherwise it runs leg `0x2a82ea0(dex, account, 0, amount)`. On
   failure, `0x2a83e50` runs `0x2a82ea0(source, account, 0, amount)` when the source is a DEX and drops that error.
   The result is then "move_token from_spot: {err}".
9. Otherwise the result is Ok(amount).

Inference: the mode-3 pass therefore moves each DEX's whole positive withdrawable amount of its collateral to spot.
A vault account moves nothing. Spot amounts are in units 100 times smaller than DEX amounts (`/ 100`). This matches
the `* 100` overflow check of the leg in RE-008-move-token-leg-115.

## Method

`verify.py` runs the target's own bytes in `tools/x86_115.py` for 251 cases:
- counters at 0, `MAX-1` and `MAX`;
- ring vault maps with wrapped heads, and leaf and two-level B-trees, with the account as a member and not;
- destination limits including negative values, `i64::MIN` and saturating differences;
- withdrawable amounts that are negative, zero and large, and requested amounts from 0 to `u64::MAX`;
- spot rows in rings, leaves and two-level trees, missing rows, other users, and hold greater than total;
- token mismatches on each side;
- every pattern of leg and undo failure;
- out-of-range indexes;
- all 25 ordered source/destination pairs over four DEXes.

The hooks check their arguments:
- leg arguments, and that the formatted and dropped errors are whole 0x70-byte copies;
- the `Display` function `0x46ef710` and both message templates;
- that allocations are freed or owned by the result.

The relocations of the three slots and the four Location records are checked against the ELF. 451 of the 530
instructions are reached. The rest are the once-cell initialiser, allocation failure, re-checks of indexes that are
already in range, and landing pads. Every result equals `model()`.

19 one-byte changes to the target are each detected (`observations.txt`).

## Implementation

`src/hl-node/src/block_actions/move_token.rs` adds `move_token(facts, counters, token, from, to, amount, events, leg)`.
It returns `Outcome::{Moved, Failed(MoveError), Panic}` and records the ordered events (withdrawable read, reports,
legs, dropped errors). Its test reads `vectors.tsv` and checks results, counters and events for every row. There is
one difference by design: the target formats a leg error and then drops the moved copy, while Rust moves it into
the result. The test checks that this pair appears exactly for those errors.

Five source faults each fail that test (`offline.log`):
- the limit ignored;
- no undo;
- no division by 100;
- vaults moving;
- the destination token checked before the first leg.

`hl-node` still refuses blocks with a class transition. The module is not wired to the engine's ledgers yet, the
leg `0x2a82ea0` is only partly reconstructed elsewhere, and hl-node has no persisted class store.

## Reproduce

```sh
p=research/work-items/RE-012-i11358-move-token
python3 -B $p/verify.py | diff -u $p/observations.txt -
CARGO_HOME=$(mktemp -d) CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --lib -- move_token
(cd $p && sha256sum -c MANIFEST.sha256)
```

Tools: Python 3.12.3, GNU objdump 2.42 (for reading only), rustc 1.95.0. `verify.py` takes about 2 s.

## Limitations

- `0x2a82ea0`, `0x447c3b0` and the counter map are hooks. What a leg changes is not shown here.
- Spot users maps with two or more users take the hashed path, which was not run. The once-cell branch
  (`0x2a84757`) was not reached.
- Next: wire `move_token` and the mode-3 pass into the engine's spot/perp ledgers, which needs `0x447c3b0` and
  the leg `0x2a82ea0` for these accounts.
