# RE-010 #3914 · Hyperliquidity seed balance

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `l1-shared`, source baseline `347aadbdbf2c9ba414426418d0f72989f0eaf642`.
Static inspection only. The [seed packet](../../exchange-hyperliquidity-seed-115/README.md)
stubbed the balance calls. This check follows their relocation and corrects
the direction of the comparison described in its step 6.

## Observed in target.log

All addresses are linked ELF VAs. The parent records connect the seed caller
to `l1/src/hyperliquidity.rs:360` via 0x646e4c8. FDEs bound inspection only.

* 0x38bc05a subtracts request +0x20 from +0x18 and saves the difference
  at stack +0x50. 0x38bc586 multiplies it by request +0x10 and passes
  the result in RDX, saturating on overflow. RSI is the first pair word
  saved at 0x38bc1aa. RBP holds the first balance word loaded at 0x38bc31f
  on a hit, also used in the zero-level check.
* The call at 0x38bc5a4 uses slot 0x64e4ed8, relocated to 0x3c4b1a0.
  Both decimal bytes (+0x49 minus +0x48) come from **one** 0x158-byte row.
  The helper constructs a power of ten and multiplies RDX by it at
  0x3c4b1d1. RDX returns the low word and RAX is one iff the product fits.
  In contrast, the price tick at 0x3be2c49 indexes two rows.
* 0x38bc5aa requires RAX == 1, then 0x38bc5b4 requires RDX == RBP.
  Either failure jumps to 0x38bc6e1, repeats the conversion and selects
  the 36 bytes at 0x7a0784 for tag 0xee.

## Inference and offline comparison

For valid metadata the held base-token wei must equal the checked conversion
of the unseeded size. `SeedCheckInput` now takes the validated base-token
`base_wei_per_sz` multiplier in place of `available_token_balance`. Both
in-tree fixture constructors were updated. No dependency or lock change.

With 20 levels, 5 seeded, size 100 and multiplier 100, 150000 passes.
At 149999 the old code still accepted the unscaled fixture value 1500
(`before.log`, exit 101). The same one-wei deficit now returns the exact
refusal (`after.log`, exit 0). At scale 10^16, 1844 fits and 1845 fails
even with the low word 3255926290448384 held. These are synthetic inputs.
`checks.log` records 25 debug tests, 3 filtered-in release tests and Clippy
on Cargo and rustc 1.97.1. No captured code was run or emulated.

## Reproduce from the repository root

GNU binutils 2.42, after `make index fde-index`. The listing retains selected
caller and tick instructions and the whole conversion FDE. Strip trailing
whitespace only. No operand masks.

```sh
(
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c - || exit 1
grep -E '^0x(38bc000|3c4b1a0|3be2a50)\s' work/index/node-115-fde.tsv
readelf -rW "$b" | grep '^00000000064e4ed8 '
objdump -d -Mintel -w --start-address=0x38bc000 --stop-address=0x38bca91 "$b" |
  sed -n '/^ 38bc020:/,/^ 38bc034:/p; /^ 38bc057:/,/^ 38bc05d:/p; /^ 38bc090:/p; /^ 38bc142:/,/^ 38bc151:/p; /^ 38bc1aa:/p; /^ 38bc31f:/,/^ 38bc331:/p; /^ 38bc3a5:/,/^ 38bc3ae:/p; /^ 38bc513:/p; /^ 38bc586:/,/^ 38bc5bd:/p; /^ 38bc6e1:/,/^ 38bc701:/p; /^ 38bca33:/,/^ 38bca3a:/p'
objdump -d -Mintel -w --start-address=0x3c4b1a0 --stop-address=0x3c4b274 "$b"
objdump -d -Mintel -w --start-address=0x3be2c49 --stop-address=0x3be2c81 "$b"
objdump -s --start-address=0x7a0784 --stop-address=0x7a07a8 "$b"
) | sed 's/[[:space:]]*$//' > work/3914-target.log
diff -u research/work-items/RE-010-node115-l1-shared-closure/seed-held-balance/target.log work/3914-target.log
```

Reproduce the expected failure in a disposable baseline with only the
regression fixture adapted to the prior input field, then run the commands
in `after.log` and `checks.log` from the patched root with
`export CARGO_TARGET_DIR="$PWD/work/3914-target"`.

```sh
base=347aadbdbf2c9ba414426418d0f72989f0eaf642
mkdir -p work/3914-base
git archive "$base" src/l1-shared src/node115-agent-erase-state src/node115-daycount-date | tar -x -C work/3914-base
sed 's/base_wei_per_sz: 100,/available_token_balance: Some(100 * 15),/' src/l1-shared/tests/integration.rs > work/3914-base/src/l1-shared/tests/integration.rs
(cd work/3914-base && CARGO_TARGET_DIR="$PWD/target" cargo +stable test -q --locked --offline --manifest-path src/l1-shared/Cargo.toml --test integration hyperliquidity_tick_ladder_cost_and_seed_validation -- --exact)
```

This models only the pure validation branch. Metadata lookup and invalid
decimal traps, the repeated call on refusal, registry writes, compiled
identity and whole-node behavior remain open. Next trace the pair lookup
into the validator to supply the base scale from actual token metadata.
No gate change.
