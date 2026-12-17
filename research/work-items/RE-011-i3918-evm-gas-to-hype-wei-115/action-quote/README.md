# RE-011 #3918 · Pending action fee on node #115

Linux x86-64, component `evm`. Initial base `347aadbdbf2c9ba414426418d0f72989f0eaf642`,
refreshed to `3ad61a3171d173378547b6bb3a32ce5fe5e87141` with no changes
to this packet or `src/evm`. Target SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The parent packet covers the converter alone. This change follows its callers
through the queue guard, price selection and combined amount check.

## Static observations

[Selected instructions](static.log) use ELF virtual addresses before load bias.
FDEs locate the containing regions. The branch and call operands establish the path.

* At 0x2bff5ce the action tag 1 arm rejects unsigned state[+0x3758] > 9
  with 0x161 before reading the price. The later success arm checks 0x1a2
  at 0x2bff950, checks the action tag again, and passes state+0x3748 to
  0x2cc9cf0. This copies 192 bytes to pointer + 192 × length then increments
  length at +0x10. This identifies the earlier tested word as the pending length.
* At 0x2bff5fe price-state tag 2 keeps 100,000,000. Otherwise slot
  0x64e7a40 reaches 0x42131e0, where only tag 1 computes a price.
  The same pair of price and conversion calls occurs at 0x54e87c0/0x54e87ec
  and 0x54eb8c0/0x54eb8ec. Their length/price offsets are respectively
  0x42c8/0x3b40 and 0x3758/0x2fd0.
* The helper passes qwords +0x230, +0x228, +8 and constants 8 and 2 to
  0x143e6d0 via 0x64df860. Interpreted as parent used, limit and base fee
  following the [shared arithmetic evidence](../../RE-011-node115-gas-price-quotes/README.md),
  target is limit / 2. Zero target or equality retains the fee. Otherwise
  divide the full distance × fee by 8 × target. The increase has minimum
  one before narrowing and checked addition. The decrease saturates.
  The helper clamps the result at 0x421320e. The Rust parent option collapses
  both fixed-price arms. PriceOverflow represents the checked failure locally.
* At 0x2bff61e the nonzero test supplies CL, with R8 carrying the limit.
  Slot 0x64e7a48 resolves to [the converter](../README.md). The product
  is rounded up in units of 10^10 and bounded by 0x0ccccccccccccccb.
  Success stores the converted amount at rsp+0x2b0. A zero return in RAX
  from 0x2bfad60 takes 0x2bffd7e directly. On the successful additional
  charge path, 0x2bff731 adds RDX, saturating on carry if the diagnostic
  at 0x2c00268 returns. Both paths compare the total against 10^10
  inclusively at 0x2bffd90. Excess gives 0x162.

## Reproduction

From repository root with GNU binutils 2.42 and the supplied
`make index fde-index` output. The filter retains instruction bytes and
operands and drops unrelated nearest-symbol labels.

```bash
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
readelf -rW "$b" | grep -E '^00000000064(df508|df520|df860|dfaf8|e4ea8|e6080|e7a40|e7a48) '
grep -E '^0x(2bfd360|54e6510|54e9610|42131e0|143e6d0|38c2000|2cc9cf0)\s' work/index/node-115-fde.tsv
for span in 2bff5ce:2bff6b3 54e8789:54e8808 54eb889:54eb908 \
  42131e0:4213225 143e6ea:143e753 143e753:143e775 143e7ab:143e811 \
  143e833:143e84b 143e87a:143e8b0 38c200d:38c209a \
  2bff716:2bff747 2c0025f:2c00281 2bffd7e:2bffd9f \
  2bff942:2bff9a1 2cc9cfb:2cc9d34; do
  objdump -dw -Mintel --start-address=0x${span%:*} --stop-address=0x${span#*:} "$b" |
    sed -nE '/^ [[:xdigit:]]+:/ {s/ <.*$//;p;}'
done
```

## Evidence

Change types: non-ui

Test results: Cargo 1.97.1 (c980f4866 2026-06-30), rustc 1.97.1
(8bab26f4f 2026-07-14), Linux x86-64, default test profile, existing lock.
Run the focused command with only the new test on base, then with
`src/evm/src/gas.rs` changed. Run the full suite on the refreshed tree.

```bash
export CARGO_TARGET_DIR=work/3918-target
cargo +stable test --locked --offline --manifest-path src/evm/Cargo.toml --test action_fee
cargo +stable test --locked --offline --manifest-path src/evm/Cargo.toml
```

Proof of change: [Before](before.log) exited 101 on missing imports.
[After](after.log) passed 4/4. [Suite summaries](suite.log) passed 58/58.
The fixed floor with absent limit yields 2,000 Core wei. A 200,000,000
parent at 10 used / 11 limit yields 4,500 with the same default.
These expectations are static projections. Build paths are redacted.

Runtime logs: [Offline mutation controls](controls.log) show failures
for a relaxed queue guard, truncated division and strict cap respectively.
Run in a fresh ignored directory with the target directory above.

```bash
p=work
mkdir -p work/3918-control
cp -r src/evm work/3918-control/
for dep in $(sed -n 's/.*path = "..\/\([^"]*\)".*/\1/p' src/evm/Cargo.toml); do
  ln -s "$PWD/src/$dep" "work/3918-control/$dep"
done
d=work/3918-control
for change in 's/pending >= 10/pending > 10/' 's/product.div_ceil(10_000_000_000)/product \/ 10_000_000_000/' 's/total > 10_000_000_000/total >= 10_000_000_000/'; do
  echo "$change"
  sed "$change" src/evm/src/gas.rs > "$d/evm/src/gas.rs"
  status=0
  cargo +stable test --offline --locked --manifest-path "$d/evm/Cargo.toml" --test action_fee > work/mutation.log 2>&1 || status=$?
  sed -n '/^running /,$p' work/mutation.log
  test "$status" = 101 && grep -q 'test result: FAILED' work/mutation.log || exit 1
done > "$p/controls.log"
```

## Limits

The quote accepts a resolved additional amount. Its source, error paths,
actual debit, queue mutation and persistence remain outside the Rust model.
Next trace 0x2bfad60 through 0x4217e60 to identify the additional amount.
No captured execution, compiled byte comparison, normalization masks,
helper closure, ABI identity or gate claim. Pinned 1.95.0 and repository-wide
checks remain with the integration owner.
