# RE-006 #3915 · Ordinary perpetual cancellation at block time

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Recorded negative controls on `35e7fdc75f4ec661b36e8d242f1d307e716792a1`.
Final component suites and focused positive rerun on
`f23384c8885e456b1f5c4b253f3173f466f3c4a2` after fast-forward.
Both component trees were unchanged between these bases. The rerun
uses the last check and suite loop below with w=work/w1.
Question for orderbook and exchange — which time reaches expiry on the
ordinary perpetual OID path, and does it change the next insertion?

## Observations

[Static trace](static.log) uses ELF virtual addresses and post-prologue
stack offsets. FDEs bound decoding. The [batch route](../../RE-010-cancel-routing-115/README.md)
and [level hit](../cancel-expiry/README.md) supplied the initial edges.

* 0x2c6ad84 saves RSI in R15. At 0x2c6b126 the reason-2 arm
  forwards it in RSI to 0x2c31910. The call at 0x2c3193a keeps RSI
  and supplies output at rsp+0x20. In 0x2c68a80, R14 saves RSI and
  RBX saves that output pointer. The +0x3ac8 vector uses stride
  0x200, then a local index times 9 times 32 selects a book.
  Stores at 0x2c68b24 and 0x2c68b28 return the book at output+0x18
  and the unchanged state pointer at output+0x20.
* Thus rsp+0x38 supplies RDI and rsp+0x40 supplies R12 then RCX at
  0x2c3196b. The callee saves RCX at rsp+0x28. On the occupied
  slab path 0x23cdc09 compares 16+4 owner bytes. A mismatch exits
  via 0x23cde4e. Child recursion and finalization reload the same
  pointer at 0x23cded5 and 0x23cdf09. The latter reaches 0x23ce3e0.
* 0x23ce3f1 saves RCX at rsp+0x30. After the price sign check at
  0x23cf55e, a level hit reloads that pointer at 0x23cf921. The
  8+4 bytes at +0x60/+0x68 and f64 at +0xa58 feed 0x23fea20 before
  vacancy at 0x23cf9ed and key deletion at 0x23cfb9a. Compare the
  [Context layout](../../RE-009-node115-locus-context-root-captures/README.md)
  and the writer at 0x4d93238 and 0x4d93260 naming +0x60 `time` and +0x6c
  `prev_time`. The [window](../window-init/README.md) is `msc.apw`.
  Count and release follow at 0x23d025e and 0x23d029c on a slot hit.
* The unsigned below branches at 0x23fed46 and 0x23ff227 allow
  expiry at equality. An expired live key permits prefix pruning.
  A miss at 0x23fed7e skips that scan. A due ordinary cursor moves
  via its next link and clears both collections. See the
  [expiry comparison](../../RE-010-node115-exchange-perp-priority-expiry/README.md).

## Implementation and limits

Exchange::begin_block supplies current milliseconds. Exchange::cancel_perp_rest
passes them with the configured seconds to Book::cancel_order_at. The book
checks the owner before refreshing the selected level and reuses its unlink
and index cleanup. Like remove_order_at it maps a signed-negative price to
NegativePriceKey on the timed path. The Book API already has milliseconds
and emits no level journal, so it calls the shared expiry logic directly.
None leaves a supplied snapshot alone. The original cancel_order API remains
untimed. No change to builder terms, reduce-only maintenance or ledger release.

The fixture reserves and appends orders 1 and 2 at 1000 and 1200 ms.
Order 1 is ordinary or bid 1. Order 2 bids 5. Cancelling 1 at 1400 ms with
a 400 ms window protects 2 against bid 9 from order 3. At 1399 ms, with
401 ms instead, or with refresh disabled, order 3 leads. The rejected
owner attempt must leave that distinction intact. The test checks the
insertion flag, surviving bid, client ID cleanup, count and reserved lots.

This is conditional on a seeded Exchange. The adapter in
src/hl-node/src/perp_ledger.rs constructs a fresh Exchange in with_exchange
and supplies neither block clock nor window to cancel. Its default None
still bypasses expiry. Seeding it and restoring persisted priority state
remain outside this patch. No new claim about recursive effects, other
callers, helper closure, whole-ELF identity or gates. Static inference
assumes ordinary SysV returns. No captured execution or byte matching.

## Offline replay

From the repository root after make doctor verify and make index fde-index.
The trace strips displayed symbol suffixes and trailing whitespace only.
No operand masks. Run in a disposable checkout with the patch applied.

```bash
mkdir -p work/w1
(
set -eo pipefail
b=artifacts/node/115/hl-node
p=research/work-items/RE-006-node115-priority-level-and-books
echo "RE-006 #3915 Linux x86-64 #115"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b"
grep 'Valid signature: artifacts/node/115/' ~/doctor.log
objdump -V | head -1
python3 -V
python3 -B "$p/caller-times/check.py" > work/w1/times
cmp "$p/caller-times/offline.log" work/w1/times
tail -5 work/w1/times
readelf -rW "$b" | grep '^00000000064e5a48 '
for pair in 459e8c:459e90 916104:91610d; do
    objdump -s --start-address="0x${pair%:*}" --stop-address="0x${pair#*:}" "$b" | tail -1 | sed 's/ *$//'
done
trace() {
    row=$(grep "^0x$1\b" work/index/node-115-fde.tsv)
    echo "$row"
    objdump -dw -Mintel --start-address="0x$1" --stop-address="$(echo "$row" | cut -f2)" "$b" |
        grep -E "^ ($2):" | sed -E 's/ <.*//;s/[[:space:]]+$//'
}
trace 4d93030 '4d932(38|3c|48|50|60|64|70|78)'
trace 2c6ad70 '2c6ad84|2c6b(12.|13.|210|225)'
trace 2c31910 '2c319(24|27|2d|35|3a|3f|44|5f|6.)'
trace 2c68a80 '2c68a(a7|b4|b7|c4|cb|f7)|2c68b(0.|24|28|3c)'
trace 23cdb30 '23cdb(43|4e|51|5.|f.)|23cdc(0.|1.|2.|3.)|23cde(4e|50|d5|e2)|23cdf(09|16|1d|2b)'
trace 23ce3e0 '23ce3f1|23cf(546|54a|55.|5bf|621|8b2|917|92.|93.|94.|951|954|977|9ed|b47|b61|b9a)|23d0(25e|268|26f|29c|3ab|3ca)'
trace 23fea20 '23fed(41|46|5e|65|69|75|7a|7e)|23feef[69b]|23ff(0e5|21a|227|22d|23[159]|473|493|49b)'
) >work/w1/static.log
```

The same test runs against the base, two one-expression controls and the
patch. Logs preserve stdout and the failure tail of stderr. Compiler
warnings stay under work/w1. Process IDs and timings vary.

```bash
cat >work/w1/run <<'RUN'
cargo +stable test --locked --offline --quiet --manifest-path src/exchange/Cargo.toml --test trading perp_rest_cancel_expires_live_priority_at_block_time -- --exact --nocapture 2>work/w1/stderr
rc=$?
echo exit=$rc
exit $rc
RUN
cat >work/w1/check <<'CHECK'
bash work/w1/run
rc=$?
sed -n '/^thread .*panicked/,$p' work/w1/stderr
test "$rc" = "$1"
CHECK
set -e
w=work/w1
s=src/exchange/src/perp_rest_risk.rs
b=src/node115-orderbook/src/matching.rs
base=35e7fdc75f4ec661b36e8d242f1d307e716792a1
cp "$s" "$w/exchange"
cp "$b" "$w/book"
restore_sources() { cp "$w/exchange" "$s"; cp "$w/book" "$b"; }
trap restore_sources EXIT
git show "$base:$s" > "$s"
git show "$base:$b" > "$b"
bash "$w/check" 101 > "$w/before.log"
restore_sources
sed -i 's/(self.block_time_ms, seconds)/(self.block_time_ms, 0.4)/' "$s"
bash "$w/check" 101 > "$w/fixed-window.log"
restore_sources
sed -i 's/self.expire_level_priority(resting.side, resting.limit_px, now_ms, seconds)/self.expire_level_priority(resting.side, resting.limit_px, resting.timestamp, seconds)/' "$b"
bash "$w/check" 101 > "$w/resting-time.log"
restore_sources
trap - EXIT
bash "$w/check" 0 > "$w/after.log"
for p in node115-orderbook exchange; do
  cargo +stable test --locked --offline --quiet --manifest-path "src/$p/Cargo.toml" >"$w/$p.log" 2>"$w/$p.err"
  echo "$p exit=$?"
done
```

[Base](before.log) and [resting time](resting-time.log) fail at 400 ms
with 3 ahead. [Constant window](fixed-window.log) fails at 401 ms with 2
ahead. [Patched](after.log) passes all eight cases. [Suite summaries](suites.log)
retain each raw result line and input hashes. Stable 1.97.1 debug tests
passed 42/42 orderbook and 222/222 exchange. Pinned 1.95.0 and repository
integration checks remain with the coordinator.

```bash
echo "RE-006 #3915 Linux x86-64 #115"
sha256sum artifacts/node/115/hl-node
cargo +stable -V
rustc +stable -V
sha256sum src/{exchange,node115-orderbook}/Cargo.lock src/exchange/{src/perp_rest_risk,tests/trading}.rs src/node115-orderbook/src/matching.rs
for p in node115-orderbook exchange; do
  echo "$p"
  grep '^test result:' "work/w1/$p.log"
  awk '/^test result:/{n+=$4;f+=$6;i+=$8} END {print n,"passed",f,"failed",i,"ignored"}' "work/w1/$p.log"
done
```
