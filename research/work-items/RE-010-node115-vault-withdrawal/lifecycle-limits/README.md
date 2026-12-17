# RE-010 #3925 · Vault deposit precedence and withdrawal reserve

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d17c249df10bc2e80e2921aa8367658b2f98fd02. The existing
`src/vaults/src/lifecycle.rs` agrees with these branches. The new
`src/vaults/tests/lifecycle_limits_115.rs` exercises previously undetected differences.

## Evidence

Change types: non-ui
Test results: 30 original tests pass even with both faults below. Both new tests fail on that copy. All 32 pass on clean Rust in debug and release.
Proof of change: the controls return NameTooShort before InitialDepositTooSmall and allow 1,800,000,018 instead of 1,800,000,017 at total 3,800,000,037.
Runtime logs: target.log contains selected ELF instructions and input hashes. before.log and after.log cover the same corrupted copy. clean.log covers the unchanged library with the new tests.

## Observations and interpretation

ELF VAs 0x2c3dc3e and 0x44aba41 call through RELATIVE slots to
0x44ae320 and 0x44abfb0 respectively. FDE ranges provide context only.
Field roles follow the vault-create-context and adjacent signed-share-product packets.

At 0x44ae347 the qword at +0x40 is compared unsigned. At or above
0x0ccccccccccccccc the result carries tag 0x154 and that exact qword at
+0x18. Values through 99,999,999 select tag 1. Only the interval between
these bounds reads name length at +0x20. Zero length selects tag 3 before
the description length load at +0x38. Both admitted endpoints use valid
metadata as positive controls.

For a half share, 0x44ac3ed truncates before subtraction at 0x44ac44c.
The leader path multiplies the remainder by little-endian binary64
0x3faaf286bca1af29 from 0x459240. Remainders 1,900,000,018 and
1,900,000,019 give 100000000.94736843 and 100000001.00000001.
After truncation, signed cmovge at 0x44ac4cb first replaces the
100,000,000 floor on the second input. Hence one extra unit of total
equity can lower the leader cap while leaving the follower cap unchanged.

These are static predictions for finite in-range inputs before the external
minimum at 0x44ac53d. No target execution, byte comparison, masks or gate
change. Next check the external limit at the same crossover with ledger fixtures.

## Reproduce

Run from repository root with the test present, after make index fde-index.
The commands use a fresh ignored copy for the two independent mutations.
Log capture trims trailing whitespace and blank lines. The last failing
Cargo invocation on the copy must return 101.

```bash
b=artifacts/node/115/hl-node
sha256sum "$b" src/vaults/{Cargo.lock,src/lifecycle.rs,tests/lifecycle_limits_115.rs}
cargo +stable -V
rustc +stable -V
objdump -V | head -1
readelf -Wr "$b" | grep -E ' 44abfb0$| 44ae320$'
grep -E '^0x44ae320|^0x44abfb0' work/index/node-115-fde.tsv
for pair in 2c3dc3e:2c3dc44 44aba41:44aba47 44ae347:44ae380 44ae3bc:44ae3c6 44ae3fb:44ae430 44ae455:44ae45a 44ac37c:44ac386 44ac3ed:44ac410 44ac43e:44ac465 44ac4a4:44ac4de 44ac538:44ac550; do
  objdump -wd -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$b" | grep -E '^ [0-9a-f]+:'
done
objdump -s --start-address=0x459240 --stop-address=0x459248 "$b"
```

```bash
set -eu
d=$(mktemp -d work/limits.XXXXXX)
git archive d17c249df10bc2e80e2921aa8367658b2f98fd02 src/vaults | tar -x -C "$d"
for dep in src/node115-vault-*; do ln -s "$PWD/$dep" "$d/src/"; done
python3 - "$d/src/vaults/src/lifecycle.rs" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text()
a = s.index('    if initial_usd >=')
b = s.index('    let name_len', a)
c = s.index('    let desc_len', b)
s = s[:a] + s[b:c] + s[a:b] + s[c:]
old = 'ratio_keep.max(LEADER_MIN_REMAINING_USD)'
assert s.count(old) == 1
p.write_text(s.replace(old, 'if ratio_keep > 100_000_001 { ratio_keep } else { LEADER_MIN_REMAINING_USD }'))
PY
control=(cargo +stable test --locked --offline --manifest-path "$d/src/vaults/Cargo.toml" --target-dir "$d/target" -q)
"${control[@]}"
cp src/vaults/tests/lifecycle_limits_115.rs "$d/src/vaults/tests/"
if "${control[@]}"; then exit 1; else test $? = 101; fi
clean=(cargo +stable test --locked --offline --manifest-path src/vaults/Cargo.toml --target-dir work/w7/target -q)
"${clean[@]}"
"${clean[@]}" --release
```
