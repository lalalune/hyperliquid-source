set -eu
p=research/work-items/RE-004-node115-part-assets-08-proof
mkdir -p work
out=$(mktemp -d work/assets08.XXXXXXXX)
rustc +1.95.0 -V
cargo +1.95.0 -V
bash "$p/build.sh" "$out" >"$out/build.log" 2>&1 || { tail -15 "$out/build.log" >&2; exit 1; }
python3 "$p/verify.py" "$out"
cargo +1.95.0 test --offline --locked --jobs 2 --release --target-dir "$out/tests" \
    --manifest-path src/node115-decimal96-normalize/Cargo.toml --lib -- --test-threads=1 >"$out/tests.log" 2>&1 || { tail -15 "$out/tests.log" >&2; exit 1; }
grep '^test ' "$out/tests.log" | sed 's/; finished in .*$//'
