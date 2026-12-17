# RE-007 #3916 · First recipient among equal holder weights

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This supersedes the [parent packet](../README.md)'s address tie-break
inference for `reconcile_pro_rata_distribution`. The prior
[holder weight findings](../holder-weights/README.md) still apply.

## Which holder receives the deficit?

At 0x3bfd3fc and 0x3bfda1f, lengths 2 through 20 reach 0x3bfda35.
This calls 0x4370dc0 with a one-row sorted prefix and 32-byte rows.
At 0x4370e17 the key is the unsigned word at +0x18. The JAE at
0x4370e1f leaves an equal predecessor in place. After shifting a
smaller predecessor, the JB at 0x4370e69 continues only over strictly
smaller words. Address bytes move with the row and never break a tie.

At length 21, 0x3bfdaa7 calls 0x36ed760 through the relative relocation
at 0x64e9198. Its call at 0x36ed807 enters 0x3e9ea20. For 21 equal
weights, the minimum run is 11. Neither JB at 0x3e9ebee or 0x3e9ec29
fires. The full run skips reversal at 0x3e9ecb2. The odd run descriptor
from 0x3e9ed00 survives the single-run exit at 0x3e9f035.

The allocation call at 0x3bfd4d6 divides then multiplies in binary64.
At 0x3d5e6d5, zero allocations survive when the minimum is zero.
The branch at 0x3bfd52a leads to the checked addition to the first
recipient at 0x3bfd848. Thus equal weights of 1 with a target of 1
give the first input 1 and the second 0, even in descending address
order. For weights 2, 1, 2 and target 7, floors 2, 2, 1 leave 2 wei
for the original first holder.

The Rust helper now stably sorts on weight alone. General stability
on large mixed runs is an inference. The checks establish the small
sort and the 21-row equal run. The local BTreeMap already yields keys
in order. These tests supply vectors directly and make no claim about
native map iteration or parallel collection. No coverage gate changes.

## Replay

From repository root with the #115 FDE index present, reproduce
[static.log](static.log) using GNU binutils 2.47. The selected instructions
retain bytes and omit symbol annotations. FDE ranges are unwind bounds.

```bash
set -eu
bin=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
grep -E '^0x(3bfd3c0|3d5e540|4370dc0|36ed760|3e9ea20)\b' work/index/node-115-fde.tsv
readelf -rW "$bin" | grep '64e9198 '
for range in 3bfd3fc:3bfd406 3bfda1f:3bfda3f 4370dc0:4370e72 3bfda9c:3bfdab2 \
    36ed7f6:36ed80c 3e9ea6c:3e9ea9a 3e9eac4:3e9ead2 3e9eaed:3e9eb11 3e9eb20:3e9eb4f \
    3e9eb50:3e9eb67 3e9ebb0:3e9ebb6 3e9ebe0:3e9ec39 3e9ec77:3e9ec8d \
    3e9ec9e:3e9ecb4 3e9ed00:3e9ed08 3e9ed3f:3e9ed49 3e9f016:3e9f037 \
    3e9f06c:3e9f07e 3bfd4d6:3bfd4db 3d5e63b:3d5e640 3d5e673:3d5e678 \
    3d5e695:3d5e69a 3d5e6d5:3d5e70c 3bfd51c:3bfd530 3bfd848:3bfd856; do
    objdump -dw -Mintel --start-address=0x${range%:*} --stop-address=0x${range#*:} "$bin" |
        grep '^ [0-9a-f]*:' | sed -E 's/ <.*$//; s/[[:space:]]+$//'
done
```

[before.log](before.log) is the original integration run with only
the test additions on the source in `c71655c394cff9d66adbc97d1a32b8f28c37cbe8`.
All three ordering tests fail. The 20-row case fails before reaching
21. The independent rounding control passes on both revisions.
Supply 9,999,999,999,999,999 rounds to 10^16 before multiplication
by 1e-6. Weights 71 and 29 then produce 72 and 28 because
`(29.0 / 100.0) * 100.0` is just below 29.

[after.log](after.log) retains the fixed integration results and
[checks.log](checks.log) the source pins, three parent checks and
74 tests per profile. Four pre-existing dependency warnings remain.
The first local doctest launch lacked rustdoc on PATH. The complete
reruns below select it explicitly. No captured binary was executed.

```bash
export RUSTDOC=$(rustup which --toolchain 1.95.0 rustdoc)
export CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_BUILD_JOBS=2
python3 -B -m unittest tests.test_spot_clearinghouse_accounting_115 -v
manifest=src/clearinghouse/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path "$manifest" --test integration -- --test-threads=1
cargo +1.95.0 test --offline --locked --manifest-path "$manifest" -- --test-threads=1
cargo +1.95.0 test --offline --locked --manifest-path "$manifest" --release -- --test-threads=1
```
