# RE-007 #3916 · Existing-token holder weights

The risk component includes l1/spot_clearinghouse. This corrects one emitted
row in src/clearinghouse/src/spot_clearinghouse.rs and exercises the public
distribution method in src/clearinghouse/tests/integration.rs. Linux x86-64
node #115 only. The digest check below precedes the static extraction and
each focused test. All addresses are ELF VAs.

## Evidence

The parent packet identifies the supply map at +0x510 and holder total at
balance +0. In 0x3bfb650 the lookup word goes to [rsp+0xe8]. The unsigned
conversion, mulsd by 0x459130 (binary64 1e-6) and truncation leave dust
wei at [rsp+0x120]. Its pointer is at +0x20 of the capture at [rsp+0x70].
The iterator at [rsp+0x38] carries that capture at +0x10. Follow the calls
0x3bfbb70 → 0x3d9ce70, 0x3d9cf05 → 0x3ec09f0 and 0x3ec0a9e → 0x38daf80.
On the leaf path the second pushed pointer gives [rsp+0x108], dereferenced
into r13 and passed in rsi. The predicate reloads this capture into r12.

On ordinary flat and tree hits, 0x38db181 and 0x38db18d load the balance.
At 0x38db1a0 sub subtracts dust. cmovb preserves flags, so jbe drops both
borrow and equality. The SIMD comparison checks 16 bytes against all ones
and the zero-extended last four against 0x453b70. A full match skips the
row. Otherwise +0x20 receives the difference and the tag becomes 1.
This identifies the weight as excess wei and the excluded key as the
existing all-ff Hyperliquidity constant. The Rust guard tests the address
early because the local balance lookup has no side effects.

The caller converts the collected rows through 0x3cc5ef0 and 0x3d6e270,
then calls 0x3bfd3c0. It sums 32-byte rows at +0x18. For supply
1,000,999,999 the cutoff is 1,000. Balances 1,003, 1,001 and 999 give
weights 3 and 1. Division then multiplication by 10 produces 7.5 and
2.5, truncated to 7 and 2. The first row takes the remaining wei at
0x3bfd848. Increasing supply by one drops the equal balance. A zero
minimum allocation exposes any incorrectly retained zero row.

## Reproduce from repository root

After make index fde-index, replay static.log with GNU binutils 2.42.
Selected instructions retain original bytes. FDE ranges are unwind bounds.

```bash
set -eu
bin=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
grep -E '^0x(3bfb650|3d9ce70|3ec09f0|38daf80|3bfd3c0|3d5e540)\b' work/index/node-115-fde.tsv
for va in 459130 453b70; do
    objdump -s --start-address=0x$va --stop-address=$((0x$va+16)) "$bin" | grep "^ $va "
done
for range in 3bfb787:3bfb792 3bfba5c:3bfbaf8 3bfbb24:3bfbb75 3bfbba1:3bfbba6 3bfbc52:3bfbc57 3bfbc78:3bfbc9b \
    3d9ce88:3d9ce91 3d9cec1:3d9cec6 3d9ceff:3d9cf0a 3ec0a07:3ec0a17 3ec0a42:3ec0a45 3ec0a8f:3ec0aaa \
    38daf93:38dafa0 38db059:38db05e 38db17d:38db1f7 3bfd429:3bfd431 3bfd4d6:3bfd4db \
    3d5e63b:3d5e640 3d5e673:3d5e678 3d5e695:3d5e69a 3d5e6d5:3d5e6de 3bfd51c:3bfd530 3bfd848:3bfd856; do
    objdump -dw -Mintel --start-address=0x${range%:*} --stop-address=0x${range#*:} "$bin" | grep '^ [0-9a-f]*:'
done
```

```bash
export CARGO_TARGET_DIR=work/target/worker4
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_spot_clearinghouse_accounting_115 -v
cargo +stable test --offline --locked --manifest-path src/clearinghouse/Cargo.toml --test integration existing_holder_weight
cargo +stable test --offline --locked --manifest-path src/clearinghouse/Cargo.toml
cargo +stable test --offline --locked --manifest-path src/clearinghouse/Cargo.toml --release
```

The focused logs retain the digest result and test runner output. On
35c10567baf5d3c794fdc743e04cdaf4bc70b210 with only the tests added,
before.log shows 6/4 and a spurious 5/5 system split. Changing only
`bal.total > dust_wei` to `>=` on the fix fails the equality control
(equality.log). Restored code passes both (after.log). checks.log records
the refreshed revision, source and lock hashes, stable 1.97.1 versions,
3/3 parent checks and 70/70 tests in each profile. Four existing dependency
dead-code warnings remain. No captured execution or byte comparison.

The parent packet's ordering inference is unchanged. These fixtures avoid
ties among emitted weights. Parallel collection, the alternate balance
source through slot 0x64e7980 and full map conversion remain unverified.
Next trace that alternate balance source. No gate change.
