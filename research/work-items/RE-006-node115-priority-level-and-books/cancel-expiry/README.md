# RE-006 #3915 · Does a cancelled order still participate in priority expiry?

Orderbook, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and control base `38362773bb6113736a7bf2a6af2315667fafc6ae`.
Extends [caller times](../caller-times/README.md), [expiry](../expiry/README.md)
and the [CGU-A modify trace](../../RE-006-node115-modify-cancel-replace/README.md).

## Observations

[static.log](static.log) uses ELF VAs and post-prologue stack offsets.
FDEs bound decoding. The selected instructions show the following path.

* At 0x2c27541 tag 2 skips the reason-2 removal at 0x2c27564.
  In 0x23ce3e0 the slot index must be below length and the 0x110-byte
  row tag must differ from 2. Both failures return zero via 0x23cf82f.
  The sign test of row+0xb0 at 0x23cf55e reaches a Result unwrap failure
  before level lookup. This precedes the separate sign check at 0x23cfb41.
* Tree and flat hits converge at 0x23cf921. The +0x60 time and +0xa58
  window reach 0x23fea20 before vacancy at 0x23cf9ed, cursor replacement
  at 0x23cfb61 and conditional key deletion at 0x23cfb9a. A missing level
  can bypass expiry via 0x23cf977. Inside expiry, unsigned below at
  0x23fed46 stops before consumption. At equality the ring advances and
  0x23fed75 calls the same delete helper. Only success allows pruning
  higher priorities at 0x23feef6. An ordinary cursor due at 0x23ff227
  advances via the still-live next link and resets both collections.
* At 0x2c277b1 the replacement gets zero at stack +0xc8, offset +0x98
  from the +0x30 pointer passed on the stack at 0x2c2780f. Six pushes,
  the return address and 0x198 local bytes put this argument at +0x1d0.
  All three calls to 0x2c3cb80 reload it into RSI. R15 preserves RSI.
  The 16-byte copy at 0x2c3ccb3 moves +0x98 to stack +0x80, offset +0x50
  from the +0x30 argument in R8 at 0x2c3cd21.
* 0x23ea324 and 0x23ea4bb save that pointer through R14 to +0x48.
  ECX clears at 0x23ea71d. The sign branch at 0x23ea8e1 either keeps zero
  or loads the zero dword from pointer+0x50. Thus on this resting path
  0x23ebeb6 saves zero at +0xa8. Expiry at 0x23ee8fd precedes the tag-1
  comparison. The unequal arm calls 0x23cd2d0 with absent successor,
  initializes only an empty cursor and jumps past ring append 0x23eeaba.
* Separately the in-place size helper 0x25da200 returns on equality or
  updates row+0xe0 and, with a level, its +0x70 aggregate. No direct expiry
  call occurs in its 471 bytes. The caller has a separate expiry call
  at 0x23f39be. See [size guard](../modify-price-guard/README.md).

## Interpretation and limits

PriorityLevelQueue::remove_order_at models a level hit with an explicit
resting priority, clock and window. It projects the sign failure to
SlabError::NegativePriceKey. The existing remove_order remains the unlink
primitive. Exchange already calls Book::expire_level_priority separately
when configured. This patch covers the queue API producing LevelDiffEvent.
It does not wire Book, reconstruct lookup or ownership checks, or change
exchange, missing-level handling or in-place mutation.

Synthetic orders 1 and 2 have priority 1 and 5 at 1000 and 1200 ms.
At 1400 ms cancellation of 1 protects 2 by draining its insertion key.
One ns earlier, cancellation deletes 1 first, so its stale ring entry
cannot drain 2. Ordinary replacement 3 and priority-9 order 4 at 1400 ms
therefore yield [2,4,3] and [4,2,3] respectively. The test also checks
the emitted successor. Slot reuse assumes no intervening allocation.

Static path inference assumes normal SysV returns, intact stack arguments
and no aliased writes by helpers. No claim that every modify rests or that
other placement arms use zero. No captured execution, byte comparison,
normalization or gate change. Next trace the other modify arm's tag source.

## Offline replay

From the repository root after make doctor verify and make index fde-index.
GNU binutils 2.42. Selected bytes retain operands, stripping symbol suffixes
and trailing whitespace. Run this block into static.log.

```bash
set -e
b=artifacts/node/115/hl-node
echo "RE-006 #3915 Linux x86-64 #115"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b"
grep 'Valid signature: artifacts/node/115/' ~/doctor.log
objdump -V | head -1
readelf -rW "$b" | grep -E '^00000000064df(508|6a0) '
objdump -s --start-address=0x5ee1af --stop-address=0x5ee1da "$b" | tail -3 | sed 's/ *$//'
trace() {
    row=$(grep "^0x$1\b" work/index/node-115-fde.tsv)
    echo "$row"
    objdump -dw -Mintel --start-address="0x$1" --stop-address="$(echo "$row" | cut -f2)" "$b" |
        grep -E "^ ($2):" | sed -E 's/ <.*//;s/[[:space:]]+$//'
}
trace 2c26ca0 '2c275(3d|41|5e|64|ac)|2c277(b1|e9|ee)|2c2780[adf]'
trace 2c3a010 '2c3a01.|2c3a(127|132|17d|188|33e|349)'
trace 2c3cb80 '2c3cb94|2c3cc(b3|bb)|2c3cd(19|1e|21)'
trace 23ea310 '23ea(324|4bb|4ca|50e|514|71d|8d5|8da|8de|8e1|8e3|90b)'
trace 23ebea0 '23ebeb6|23ee(1cf|1d6|8f.|90e|916|97e|99f|9ca|9cf|9d.|9e.|a45|aba)'
trace 23ce3e0 '23ce3f1|23cf(52.|53.|54.|55.|5bf|621|82f|842|8b2|917|91a|91e|92.|93.|94.|95.|96.|99.|9a2|9d6|9da|9e.|b4.|b5.|b6.|b7a|b9a)|23d03(ab|ca)'
trace 23fea20 '23fed(41|46|5e|65|69|75|7a|7e)|23feef[69b]|23ff(0e5|21a|227|22d|23[159]|395|473|493|49b)'
trace 23f0a80 '23f20f0|23f39be'
trace 25da200 '25da(211|218|21b|221|234|309|321|327|333)'
```

In a disposable checkout run the following with stable 1.97.1, debug
profile. [Before](before.log) routes the same inputs to the base primitive
and fails 3/3. [Reversed](reversed.log) moves expiry after unlink and
fails 2/3. [After](after.log) passes 3/3 focused and 41/41 crate tests.
Logs retain process IDs and timings. Pinned 1.95 testing remains with integration.

```bash
base=38362773bb6113736a7bf2a6af2315667fafc6ae
set -e
p=src/node115-orderbook
s=$p/src/priority_level.rs
t=$p/tests/priority_expiry.rs
d=research/work-items/RE-006-node115-priority-level-and-books/cancel-expiry
w=work/w1
mkdir -p "$w"
run_tests() { cargo +stable test --offline --locked --quiet --manifest-path "$p/Cargo.toml" "$@"; }
check_cancel() {
    rc=0
    run_tests --test priority_expiry cancel_ -- --test-threads=1 || rc=$?
    echo exit=$rc
    test "$rc" = "$1"
}
cp "$s" "$w/good"
cp "$t" "$w/test"
trap 'cp "$w/good" "$s"; cp "$w/test" "$t"' EXIT
git show "$base:$s" > "$s"
sed '/^    fn cancel(/,/^    }/ {s/remove_order_at(/remove_order(/;s/nanos: u32/_nanos: u32/;/clock(nanos),/d;/^ *0\.4,$/d;}' "$w/test" > "$t"
check_cancel 101 > "$w/before.log" 2>&1
cp "$w/test" "$t"
sed '/^        self.expire_priority(slab, time_millis(now), window_seconds);$/d
/^        self.remove_order(slab, slot, priority, asset, book_total, diffs, sink)$/c\        let result = self.remove_order(slab, slot, priority, asset, book_total, diffs, sink)?;\n        self.expire_priority(slab, time_millis(now), window_seconds);\n        Ok(result)' "$w/good" > "$s"
check_cancel 101 > "$w/reversed.log" 2>&1
cp "$w/good" "$s"
trap - EXIT
{
    cargo +stable -V
    rustc +stable -V
    sha256sum "$p/Cargo.lock" "$s" "$t"
    rustfmt +stable --check --edition 2024 "$s" "$t"
    check_cancel 0
    run_tests
    echo exit=$?
} > "$w/after.log" 2>&1
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
