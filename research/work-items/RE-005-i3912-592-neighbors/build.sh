#!/bin/bash
# Run from repository root on Linux x86-64 with the installed matching rustc.
set -euo pipefail
p=$(dirname "$0")
d=$1
[[ "$d" =~ ^work/[A-Za-z0-9_-]+$ ]]
mkdir "$d"
rustc +1.95.0 -vV >"$d/compiler.txt"
grep -Fxq 'host: x86_64-unknown-linux-gnu' "$d/compiler.txt"
grep -Fxq 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860' "$d/compiler.txt"
opts=(--edition=2024 --crate-name pair --target x86_64-unknown-linux-gnu
      -Crelocation-model=pie -Coverflow-checks=yes -Ccodegen-units=1
      -Copt-level=3 -Cllvm-args=-inline-threshold=100 -Cllvm-args=-threads=1)
rustc +1.95.0 "${opts[@]}" --crate-type=lib --emit=obj "$p/outer.rs" -o "$d/pair.o"
# Counterexample with the same equality predicate and opposite operand order.
mkdir "$d/swap"
cp "$p/action.rs" "$d/swap/"
sed 's/query == row.name/row.name == query/' "$p/outer.rs" >"$d/swap/outer.rs"
grep -Fq 'row.name == query' "$d/swap/outer.rs"
rustc +1.95.0 "${opts[@]}" --crate-type=lib --emit=obj "$d/swap/outer.rs" -o "$d/swap.o"
rustc +1.95.0 "${opts[@]}" --test "$p/outer.rs" -o "$d/cases"
"$d/cases" --test-threads=1 | tee "$d/tests.log"
