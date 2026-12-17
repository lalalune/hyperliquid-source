set -eu
t=$(mktemp -d work/storage.XXXXXX)
cp -r src/node115-daycount-date/{Cargo.toml,src} "$t/"
mkdir "$t/advance"
cp src/node115-twap-advance/{lib.rs,Cargo.lock} "$t/advance/"
sed 's|../node115-daycount-date|..|' src/node115-twap-advance/Cargo.toml > "$t/advance/Cargo.toml"
for mutation in 's/q.len() < 64/q.len() <= 64/' 's/t.len() < 32/t.len() <= 32/'; do
    sed "$mutation" src/node115-twap-advance/orders.rs > "$t/advance/orders.rs"
    if cargo test --offline --locked --lib --manifest-path "$t/advance/Cargo.toml" replacement_at_capacity >"$t/test.log" 2>&1; then
        exit 1
    fi
    echo "$mutation"
    grep -E 'assertion failed|test result: FAILED' "$t/test.log"
    grep -q '0 passed; 1 failed' "$t/test.log"
done
