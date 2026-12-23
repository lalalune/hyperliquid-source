# RE-006 #3915 — Perpetual price rejection before and after maker removals

Component `orderbook`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and replay reference `979e2fa219541d989738686f494d3d5c00d0d557`.
The bounded question is whether a rejected price preserves earlier fills
and queued maker removals in the standalone Rust book.

## Observations

The ELF virtual addresses in [instructions.txt](instructions.txt) are inside
the following half-open `.eh_frame` ranges, checked against the #115 FDE
index. Caller `0x58fc770..0x58fe4cb` calls `0x5901dd0..0x5905ce9` at
`0x58fcdce`. The latter calls `0x5911dd0..0x591273f` for a maker.
Both price checks call through slot `0x64e5a70` whose `R_X86_64_RELATIVE`
addend is `0x4488e00` (FDE ending at `0x44895ee`). [replay.py](replay.py)
observes CL, R8 and the returning AL at the two call sites. It uses the
[existing interpreter fixture](../RE-006-i3915-perp-match-emulation-115/emulate.py)
with a fresh four-user, unflagged perpetual market per scenario. Each
insertion reads and updates the same emulated state in its scenario.

* `0x5902edc` checks each crossing level once, before the maker step.
  Failure goes to `0x5903875`. With no previous fill, `0x5903921..0x590392f`
  forms `2^63 + 19` and the pending removals are left unapplied. With
  fills, `0x5903889` clears the rest flag. The fills remain and the
  rejected level stays intact.
* The removal call at `0x5903b8c` precedes the original-limit check at
  `0x5903cfb`. On failure, `0x590421d` tests the fill count and
  `0x59056b9..0x59056c7` forms the same rejection word if empty.
  Earlier removals persist. With fills, no remainder rests.
* In `bid_self_later`, E's own ask at 50,000 and C's ask at 52,000 both
  survive E's rejected 1,000-lot bid. In `bid_self_rest`, remove C's ask
  from the input. The same two prices are checked, the same error comes
  back, and E's original ask is now gone with status 9. The ask-side
  fixtures mirror this with a 48,000 limit.
* In `bid_fifo`, two 500-lot fills at 50,000 survive rejection of the next
  level. In `bid_rest_same`, a fill and a rest at the same price cause
  two independent checks. ALO crossing and IOC non-crossing errors
  precede both checks.

## Implementation and comparison

`Book::insert_order` consults `BookRiskOracle::perp_price_allowed` on
perpetual books. The callback defaults to permissive for existing oracles
with no market data. The fixture supplies the single-band binary64 arithmetic
from [the exchange price gate](../RE-010-node115-exchange-perp-match-entry/README.md)
with mark 50,000 and leverage 25. Dividing and subtracting before comparing
to 1/25 puts 52,000 bids and 48,000 asks just outside the threshold.
51,999 bids and 48,001 asks pass. This is a caller-supplied market policy.
`OrderStatus::PriceBand` labels a successful non-resting partial execution
by its observed stopping condition. It is a Rust interpretation, distinct
from the target's raw error code 19 on an empty fill list.

The [base probe](baseline.log) finds 18 differences across 80 insertions
in reply or total live size using the prior unbounded oracle. The
[configured callback test](after.log) agrees on all 80, including
92 ordered price checks, 20 fills, the returned resting flag, per-maker
cancellations on success, aggregate size, last price, ordered live rows
and positions. The target record retains error-side events even though
the Rust error type exposes no cancellation list. The Rust test checks
their effects on the live rows. The extra spot test only checks that
this perpetual callback is bypassed.

[Raw output](raw.jsonl) includes calls, event counts, statuses, slot
projections, positions and observed trade bounds. [vectors.tsv](vectors.tsv)
contains the compared fields. [replay.log](replay.log) records four
branch inversions that change output. The initial `ask_self_later`
inversion at `0x5902ee4` only changed the trace, as the first check
then rejected instead of the second. The `ask_first` control at the same
branch changes the reply, book, fills and statuses.

## Reproduce

Run from the repository root. Tested on Darwin 25.6.0 arm64 with Python
3.12.14, GNU binutils 2.47.20260726 and rustc 1.95.0 (59807616e). Cargo
used the component lockfile, host debug profile and one build job.
The comparison reads ELF bytes offline. It never starts the captured node.
Only memory, allocation and deterministic randomness primitives are stubbed.
The configured diagnostic hook was never reached.

```sh
p=research/work-items/RE-006-i3915-pair23-A-perp-price
export CARGO_BUILD_JOBS=1
python3 -Bu "$p/replay.py" | diff -u "$p/replay.log" -
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
readelf -Wr artifacts/node/115/hl-node | grep '064e5a70'
objdump -dw -Mintel --start-address=0x58fc770 --stop-address=0x5905ce9 artifacts/node/115/hl-node \
  | sed -E 's/ +<[^>]+>$//' \
  | grep -E '^ (58fcdce|5902edc|5902ee[24]|5902f5b|590387a|5903883|5903889|5903921|590392b|5903b8c|5903cfb|5903d0[13]|590421d|5904226|59056b9|59056c3):' \
  | diff -u "$p/instructions.txt" -
cargo test --offline --locked --manifest-path src/node115-orderbook/Cargo.toml \
  --test perp_price_115 --test perp_match_emulation_115 --test integration --test adversarial_matching
```

For the old-source control, use a scratch copy with the exact same
fixtures. The passing test asserts the expected 18 differences.

```sh
tmp=$(mktemp -d work/price-115.XXXXXX)
mkdir -p "$tmp/src/node115-orderbook/tests"
ln -s "$PWD/research" "$tmp/research"
base=979e2fa219541d989738686f494d3d5c00d0d557
git archive "$base" src/node115-orderbook/Cargo.toml src/node115-orderbook/Cargo.lock \
  src/node115-orderbook/src | tar -xf - -C "$tmp"
awk -F'"' '/^name = / {print $2}' "$tmp/src/node115-orderbook/Cargo.lock" | while read -r dep; do
  test "$dep" = node115-orderbook || ln -s "$PWD/src/$dep" "$tmp/src/"
done
cp "$p/baseline.rs" "$tmp/src/node115-orderbook/tests/"
cargo test --offline --locked --manifest-path "$tmp/src/node115-orderbook/Cargo.toml" \
  --test baseline -- --nocapture
```

## Limits and next question

This is bounded behavior evidence. No source byte windows, relocation
masks, whole-ELF comparison or identity credit are proposed. Fee settlement,
account balances, full event payloads, linked orders, allocator and unwind
identity, timed and dual price bands, and indirect-call closure remain
outside this comparison. The existing exchange implementation retains its
own market lookup. The standalone book still needs a configured oracle to
enforce the band. Next, compare the paired-margin failure edges at
`0x591256e` against standalone book behavior when both participants fail.
Issue #3915 and the identity gate remain open.
