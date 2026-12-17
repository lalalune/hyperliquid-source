# RE-010 #3919 · Ordinary perpetual fill to builder credits

Exchange, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base in [offline.log](offline.log). The [maker trace](../maker-builder-3919/)
stops at a limit quote. Projection 1fccf3444a46b86202cb6f78f0a7ba8db9fb39fc
was inspected separately and is outside this base. This follows one
successful ordinary cross with opposite sides, valid indices and returning
helpers. [Static excerpts](static.log) use ELF VAs and function-local RSP.
Unwind extents bound disassembly only.

## Which store comes first?

* 23ecf75 calls 23f5460. 23f5aa2 and 23f5ac1 construct sides 0 and 1.
  22eff3e compares the side with slab +d2. Equality selects slab +78,
  otherwise context +58 points to taker descriptor +10. Each clones
  length × 32 bytes, writes the optional builder at side +b8 (fee +d0,
  address +d8), and initializes side +30 to 2. The two outputs at
  +4f8 and +1b0 are repacked at +618 and +738. Price × matched lots
  goes to fill +258 and taker side to +274. On the successful 4486790
  check, the first ten bytes and 26e-byte tail move to +890. The caller
  copies 278 hex bytes from +8d0 to +410.
* 23ed1bb enters 44859a0 before the size update at 23ed233.
  Side **0 (bid) then 1 (ask)** follows the loop at 4485af2/4486392
  and signed lots in [settlement](../../RE-010-node115-netting-settlement/).
  4485b6d sets quote +3c when side equals fill +274. The taker uses
  the low rate (+8 active, +68 default), maker the high (+10, +70).
  Either may be first. Quote +18 is actual notional and +20 the
  optional side builder. Mode +3d comes from exchange +b9a.
* Among fee writes, 4486085 passes debit minus rebate by pointer on
  the stack. 4202361 subtracts it at account +48 or position +8 when
  the position byte is nonzero. Then DEX +4a8 loses trial if nonzero,
  referral if present, and the **unscaled builder pool** at 44862ab
  if present, even for zero. 4486334 installs the 88 hex byte quote
  at side +30 before 448637d updates the position. No claim about the
  first allocation, index maintenance or a failing helper.

## Amount and destination

For small finite products, let B be the signed truncated base after
[rate adjustments](../../RE-010-node115-netting-fees/). D is
`trunc((fee / 100000.0) * notional)` in binary64. Debit is positive
part of B plus trial plus D. Rebate is the negative magnitude if B < 0.
The pool starts at D. Only B > 0 reaches 3c160c5. Nonzero mode returns
false at 3c154d4. On success with positive truncated B × returned factor,
3c16298 subtracts that amount from B for further allocation, 3c162a0
adds it to the pool, clears referral presence and restores the original
debit. Thus even a present zero fee can have a payout conditional on
the tier helper. A rebate alone cannot trigger this addition.

* 23ed6be appends the settled fill. Vector +188 moves via +178 → +7b0
  → +6f8 (hence +708) → return +0. 23eb023 passes its pointer/count
  to 276d4d0. 2370c80 and 294b130 clone both sides via 296d3c0.
  That helper independently clones the quoted list at side +58, pointer
  +60, length +68, total +70 and destination +78.
* After tag 6, 276db07 and 276dd72 append tag 8 events in order with
  payload +282 equal to 0 then 1. 2c3cd5b drains the shared vector.
  Jump table 5ec98c entry 6 selects 2419c2b. 294b2e6 swaps the original price and asset qwords.
  Event payload +248 is therefore price. 2419e69 and 2419e79
  restore price then asset. Nonzero price takes the
  clone and dispatch path at 2419ee5. Price zero branches past it at
  2419cc5. 448973b selects the event side, independent of taker status.
* For a quoted side, 4489b71 credits the user's extra word first.
  46a68e0 checks pool × 100 before 4489d83 distributes. User protocol
  +28 and any referral precede builder rows. Each row gets
  `trunc((numerator / 100000.0) * scaled_original_pool)`. Excess over
  remaining skips the row. 3c1b315 sends the residue to the builder
  address. Zero skips lookup. Each nonzero credit writes cell +8 at
  3c1a340 before the second map (+138) word +0 at 3c1a38c, keyed
  by recipient and DEX +58. See [generic distribution](../../fees-credit-distribution-115/).

## Offline reproduction from repository root

Run `make index fde-index` first. With cached dependencies and a fresh
work/dist3919 directory, run in Bash

```sh
set -eu
d=research/work-items/RE-010-node115-exchange-perp-match-entry/fill-distribution-3919
w=work/dist3919
mkdir -p "$w"
git rev-parse HEAD
cargo +stable -V
rustc +stable -V
readelf --version | head -1
sha256sum artifacts/node/115/hl-node
python3 -B "$d/trace.py" >"$w/static.log"
cmp "$d/static.log" "$w/static.log"
cargo +stable build --locked --offline --manifest-path src/node115-fees/Cargo.toml --target-dir "$w/target"
deps=$w/target/debug/deps
rustc +stable --edition=2024 "$d/check.rs" -L dependency="$deps" --extern node115_fees="$w/target/debug/libnode115_fees.rlib" --extern node115_assets="$(echo "$deps"/libnode115_assets-*.rlib)" -o "$w/check-split"
sed 's/payouts 28 33 39/payouts 29 33 38/' "$w/static.log" >"$w/integer.log"
if "$w/check-split" <"$w/integer.log"; then exit 1; else echo "integer control exit $?"; fi
"$w/check-split" <"$w/static.log"
```

Six displacement/selector mutations rejected. Synthetic maker and taker
rates are −1/4096 and 1/2048. Factor 0.25 is an assumed helper result.
At notional 100000, fee 13 gives 12 instead of integer 13. Fee 1 gives
100 scaled, split 28/33/39. Integer 29/33/38 failed (exit 101), then
10/10 projections agreed across both existing Rust credit maps. These
test only scaling and payout. No execution of the capture, full CFG,
tier eligibility proof, actual state replay, normalization, byte identity
or gate claim. Next verify a reachable nonzero tier factor and zero-price
routing before wiring the complete exchange path.
