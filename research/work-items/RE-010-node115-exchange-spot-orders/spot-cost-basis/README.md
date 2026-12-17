# RE-010 · Spot cost basis on a partial debit

Exchange, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `631702c5cf57b47cc41321334fca5ce47d5f1326`.
Reviewed `7adac285933c50483f273e3400e0e67514ae64f7` by git show only.
This extends the tests beyond the parent packet's admission scope.
Does an exact rational result survive a proportional debit?

## Observations

[Selected instructions](target.txt) use ELF virtual addresses. The call at
0x241accf resolves through 0x64e5b70 to 0x3c0dea0. The two debit paths
take totals from participant +8 and +16. Both skip the +16 entry write
on an unsigned comparison at or above 0x28f5c28f5c28f5c. Below it,
for positive entries and totals, the first path divides at 0x3c0e101,
then calls 0x46a6aa0 to multiply and truncate. The second does all three
inline at 0x3c0e44d, 0x3c0e459 and 0x3c0e494. The balance routine at
0x3bfa910 has the same arithmetic in this domain. FDEs bound inspection
only. No instruction bytes were normalized.

## Interpretation and limits

With a total and entry of 100, leaving 29 gives a binary64 product one
representable step below 29, hence 28. At half remaining, converting
the entry just below the cutoff rounds it up before scaling. The cutoff
itself converts to the same double but bypasses scaling entirely.
The last five lines of target.txt give entry, remaining, hypothetical
product, guarded result and exact integer alternative under default
round-to-nearest arithmetic.

Main already has this calculation in the exchange re-export of
`SpotBalance::apply_delta`. The PR's `spot_cost_basis.rs` agrees on
these branches. Its fill path requires `SpotFill`, absent on main.
The test checks only the entry word for valid debits using synthetic
pre-debit totals. It cannot substitute the balance mutation for the
fill handler, which reads captured totals and writes entry only.
The next check is participant selection against the post-settlement
ledger when that handler is integrated. No target execution, compiled
identity comparison or gate change.

## Evidence

Ubuntu 24.04 x86-64, GNU binutils 2.42, Python 3.12.3, Rust and Cargo
1.97.1 via installed stable. The pinned 1.95.0 was unavailable and
rustup could not create its temporary file. No toolchain changes.
[Offline excerpts](tests.txt) show the missing test target on base,
two passes across five cases after adding the test and both failures
when only the expected values are replaced with exact integer results.
The base had a coverage gap. Production behavior is unchanged.

Run from the repository root after `make index fde-index`. Run the
Cargo command before and after adding the test. Run the remaining
commands with the new file. The temporary integer control should exit 101.

```sh
w=work/re010-cost
t=src/exchange/tests/spot_cost_basis.rs
mkdir -p "$w"
export CARGO_TARGET_DIR=$w/target
cargo +stable test --locked --offline --manifest-path src/exchange/Cargo.toml --test spot_cost_basis
b=artifacts/node/115/hl-node
sha256sum "$b" "$t" src/exchange/Cargo.lock
grep -E '^0x(3c0dea0|3bfa910|46a6aa0)\b' work/index/node-115-fde.tsv
readelf -rW "$b" | grep '064e5b70 '
for span in 241acbf:241acd5 3c0dea0:3c0e4fb 46a6aa0:46a6b4a 3bfa910:3bfac09; do
  objdump -d -Mintel -w --start-address=0x${span%:*} --stop-address=0x${span#*:} "$b"
done | grep -E '^ (241accf|3c0(defb|df02|df9b|dfa0|e07d|e08d|e096|e0a3|e0ad|e0b0|e101|e105|e178|e17d|e299|e37c|e3d5|e3de|e3eb|e3f5|e3f8|e44d|e454|e459|e494|e4d5)|46a6(aa5|aaa|b01)|3bf(aa9f|aaa6|aab3|aabd|aac0|ab15|ab1c|ab21|ab5c|abc7)):'
python3 - <<'PY'
limit = 0x28f5c28f5c28f5c
for entry, left in [(100,30),(100,29),(100,28),(limit-1,50),(limit,50)]:
    product = float(entry) * (left / 100)
    result = int(product) if entry < limit else entry
    print(entry, left, product.hex(), result, "integer alternative", entry*left//100 if entry < limit else entry)
PY
sed -e 's/(71, 28)/(71, 29)/' -e 's/92_233_720_368_547_760/92_233_720_368_547_757/' "$t" > "$w/integer.rs"
deps=$CARGO_TARGET_DIR/debug/deps
rustc +stable --edition=2021 --test "$w/integer.rs" -L dependency="$deps" --extern exchange="$(echo "$deps"/libexchange-*.rlib)" -o "$w/integer"
"$w/integer" --test-threads=1
```
