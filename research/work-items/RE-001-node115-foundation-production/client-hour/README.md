# RE-001 #3906 | Which wall-clock samples skip the client table?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The pure predicate in `src/node115-base/src/production.rs` covers one
branch before the age decision from `df8cc516dd6f8a531fa49b3ded4895b56ef88f37`.
That separate change was absent on the tested main checkout.

## Observed control flow

[Selected instructions and relocations](target.txt) use ELF VAs.
From the [client adapter](../README.md), calls at 0x155f957 and
0x155f99f resolve to the builder at 0x1564b30 and monitor at 0x1565f40.
On the taken edge at 0x1566441 the monitor calls clock_gettime with
clock ID zero at 0x1566621. After checking the result and nanoseconds
it passes the sample and a zero pair to 0x5c84210. The success path
takes the seconds remainder modulo 86400, with a sign correction at
0x156681a. The minute calculation starts at 0x1566821.

The unsigned branch at 0x1566866 jumps to 0x15670d8, advancing the
record by 0xb0. Fallthrough loads the table from +0x60 and calls slot
+0x28 at 0x1566881. The builder stores 0x63fe5b8, so this resolves
through 0x63fe5e0 to 0x1565360. The entry path reads another clock
sample at 0x1566954 before the elapsed comparison at 0x1566dcd and
possible age call at 0x1566de0.

## Interpretation and limits

Use whole UTC seconds since midnight from the **outer** sample.
The integration test evaluates the multiply/shift sequence, low-word
rotate and unsigned comparison for all 86,400 valid inputs. Exactly
1,440 skip the table, seconds 0 through 59 of every hour. The other
84,960 enter the table path. A true result alone cannot authorize a
restart. The code reads no clock or file and starts no process.

The predicate assumes successful time conversion. No claim about
invalid inputs, clock errors, calendar validation, Rust ABI, compiled
identity or complete FDE coverage. No masks or gate changes. Next
resolve the earlier +0x68 comparison and its alternate argument-3 path.

## Evidence

Change types: non-ui

Test results: Tested the change on `48b003f964f215f048a8a3a495d1fcb0040bd607`.
The base failure, mutation and scratch merge used
`40f195aadea7f5b49d61665da4ffe74cbeb00788`. The crate and parent packet
were unchanged between these revisions. GNU binutils 2.42, cargo 1.97.1
(c980f4866), rustc 1.97.1 (8bab26f4f), LLVM 22.1.6 on x86_64 Linux.
The supplied doctor and index logs reported static readiness, verified
inputs and the #115 indexes. Pinned 1.95.0 replay remains with integration.

Proof of change: With only the test added, [E0432](before.log) gives
exit 101. Changing only `% 3_600 >= 60` to `% 3_600 > 60` in the new
predicate [fails both tests](mutant.log) at second 60, exit 101.
Restoring the inclusive comparison [passes both](after.log), exit 0.

Runtime logs: Offline diagnostics and test sections retain raw results
without build paths or dependency warnings. Run from the repo root
after `make index fde-index`. Compare the following output to target.txt.

```bash
set -euo pipefail
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
grep -E '^0x(155f8d0|1564b30|1565360|1565f40|1567c10)\s' work/index/node-115-fde.tsv
readelf -rW "$b" | grep -E '^000000000(63fe5e0|64e1170|64e1178|64e1248|64e1250) '
objdump -wd -Mintel --start-address=0x155f8d0 --stop-address=0x15677fe "$b" |
  sed -nE '/^ (155f(957|99f)|156(508b|5092|643a|6441|68e4|691f|6954|6dcd|6dd1|6de0)):/p
           /^ 156661c:/,/^ 15666ab:/p
           /^ 1566814:/,/^ 1566881:/p
           /^ 15670d8:/,/^ 15670f0:/p' | sed 's/ *$//'
```

```bash
export CARGO_TARGET_DIR="$PWD/work/client-age-target"
s=src/node115-base
cargo +stable test --locked --offline --manifest-path "$s/Cargo.toml" --test production_client_hour
rustfmt +stable --edition 2024 --check "$s/src/production.rs" "$s/tests/production_client_hour.rs"
```

[Combined check](combined.log) passed all four tests in a scratch copy.
An initial copy linking only direct dependencies lacked the transitive
node115-checkpoint-clock-text crate. Exposing the existing sibling
directories in work/ resolved it. Reproduce with the pending commit available
and a fresh scratch directory.

```bash
m=work/hour-join/node115-base
mkdir -p "$m/tests"
cp -R "$s"/{Cargo.toml,Cargo.lock,src} "$m/"
ln -s "$PWD/$s/vendor" "$m/vendor"
for dep in "$PWD"/src/*; do
  if ! test -e "work/hour-join/${dep##*/}"; then ln -s "$dep" work/hour-join/; fi
done
git show 40f195aade:"$s/src/production.rs" >work/hour-base.rs
git show df8cc516dd:"$s/src/production.rs" >work/hour-age.rs
git merge-file -p "$s/src/production.rs" work/hour-base.rs work/hour-age.rs >"$m/src/production.rs"
cp "$s/tests/production_client_hour.rs" "$m/tests/"
git show df8cc516dd:"$s/tests/production_client_age.rs" >"$m/tests/production_client_age.rs"
cargo +stable test --locked --offline --manifest-path "$m/Cargo.toml" --test production_client_hour --test production_client_age
```
