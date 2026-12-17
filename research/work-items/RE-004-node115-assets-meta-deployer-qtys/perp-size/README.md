# RE-004 #3908 · Perpetual size conversion above six decimals

Component `assets`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Does the size helper enforce the price exponent guard? The previous
`src/node115-assets/src/meta.rs` applied it to both. At seven decimals
10,000,000 units returned `InvalidPerpSzDecimals(7)`. The corrected result
is exactly 1.0. The public validated precision accessor and price checks stay intact.

## Observations

`static.log` uses ELF VAs. The direct call at `0x51fa4fe`, two returns,
error call and unwind range support reviewing `[0x50beb30,0x50bebba)`.
Zero RDI returns positive zero before reading metadata. For nonzero RDI,
the quotient and remainder of RSI by 10,000 must match the namespace at
metadata +0x50 and fall within the length at +0x10 respectively. Failure
uses Location `0x64768a8` (parent packet, `l1/src/perp_meta.rs:163:38`).
The price path compares the row byte against seven at `0x50bead0`.
The size path zero-extends that byte at row +0x1d, stride 32, directly
into the index used by `divsd` at `0x50beb9c`.

`check.py` models the two packed lanes from ELF constants. Subtracting
2^52 and 2^84 gives the low word and the high word times 2^32. With
nearest-even binary64 addition, 2^64 − 1025 rounds down and 2^64 − 1024
rounds to 2^64 before division. All 256 divisors match the existing
successive multiplications in `qtys.rs`. The table is shared in Rust.
The 12 rows in `static.log` give index, unsigned input and expected result
bits in test order. Wrong stride and once-rounded 10^25 both change the
index-25 result. Neither control changes the artifact.

## Reproduce from repository root

Baseline `347aadbdbf2c9ba414426418d0f72989f0eaf642` with only
`tests/perp_size.rs` added to the crate gave exit 101 (2 pass, 1 fail).
The same focused command passed 3/3 after the fix. See `before.log` and
`after.log` from the test runner onward. After refreshing to
`0fa6b4caa5e2aa1b6d4b78b83555ec1839b5f72a` (unchanged crate), 41/41
debug tests, 3/3 focused release tests and 7/7 Python checks passed.
`checks.log` records tool versions, source and lock hashes and summaries.

```sh
make index fde-index
bin=artifacts/node/115/hl-node
p=research/work-items/RE-004-node115-assets-meta-deployer-qtys/perp-size
python3 "$p/check.py"
grep -E '^0x50be(a90|b30)' work/index/node-115-fde.tsv
readelf -rW "$bin" | grep -E '^0*64(768a8|78258|df830|df848) '
objdump -wd -Mintel --start-address=0x51fa4f1 --stop-address=0x51fa509 "$bin"
objdump -wd -Mintel --start-address=0x50beacb --stop-address=0x50beadd "$bin"
objdump -wd -Mintel --start-address=0x50beb30 --stop-address=0x50bebba "$bin"
export CARGO_TARGET_DIR=work/target/re004-perp-size RUST_TEST_THREADS=1
a=src/node115-assets
cargo +stable test --locked --offline --manifest-path "$a/Cargo.toml" --test perp_size
cargo +stable test --locked --offline --manifest-path "$a/Cargo.toml"
cargo +stable test --locked --offline --manifest-path "$a/Cargo.toml" --release --test perp_size
python3 -m unittest tests.test_assets_meta_deployer_qtys_115 tests.test_assets_qtys_meta_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Limits

Size and price names are inferred. Rust maps native lookup failures to
typed errors. Only the zero-fast wrapper models the early return.
These synthetic boundary rows establish helper behavior. Whether upstream
metadata construction admits values above six remains open. Trace those
checks next. Static work only, no target execution, compiled byte comparison,
normalization, whole-caller equivalence or gate claim.
