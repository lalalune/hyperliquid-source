# RE-007 #3916 · Final margin comparison at 0x469b990

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [parent packet](../README.md) records the final expression in step 4
of the margin test. The Rust projection treated every nonzero byte after
XOR as true. For a synthetic evaluation tag of 3, give the caller unit
1, third −101 and all other numerical inputs zero. The remainder is 0
and the second comparison fails. Rust returned Pass. The caller returns
Fail because `((3 ^ 1) | 0) & 1` is 0.

## Evidence and scope

The [instruction rows](../function-rows.tsv) and [static replay](static.txt)
cover the caller FDE [0x469b990, 0x469bc9f). 0x469babb compares the full
evaluation tag with 2 and 0x469bac0 returns 2 on equality. Only tag 1 adds
the second word at 0x469bb07..0x469bb18. At 0x469bb1b..0x469bb26 the two
signed comparisons with −100 produce bytes CL and DL, each either 0 or 1.
0x469bb29 toggles bit zero of AL, 0x469bb2b ORs in DL, and 0x469bb2d
ANDs with CL. Only bit zero survives. The patch changes the final test
alone. Tags 0, 1 and 2 keep their original behavior.

The [matrix](matrix.tsv) supplies one row per Rust byte tag. After the tab
are nine return bytes written as decimal digits. The outer loop selects
extra and the inner loop selects third from −101, −100, −99 in order.
All rows use unit 1 and the other fields zero. The [original test
output](before.txt) on `432bf79d6e7fe10a6a022f9ce7d14f1ed4486f55` with
just the new test and fixture shows 254 mismatches. Each of the 127 odd
tags above 1 failed two cases. Six single-byte changes in the interpreter
altered a result, including changing the tag-2 branch condition.

The interpreter follows the actual caller and lookup with synthetic inputs
and the parent packet's recorded helper contracts. The result of the call
at 0x469bab2 to 0x448bc30 is supplied. The matrix covers a byte-wide Rust
API. It does not establish that ordinary fills generate tags above 2 or
model the complete 32-bit tag domain. No captured process ran.

## Reproduction

From the repository root with the pinned artifact and offline dependencies,
compare the static outputs and then run the Rust checks.

```sh
d=research/work-items/risk-position-family-115/margin-tag-3916
log=$(mktemp)
python3 -B "$d/replay.py" 2>"$log" | cmp - "$d/matrix.tsv"
cmp "$log" "$d/static.txt"
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/clearinghouse/Cargo.toml --test margin_tag_115
cargo +1.95.0 test --offline --locked --manifest-path src/clearinghouse/Cargo.toml
```
