set -eu
rustc -V
cargo -V
sha256sum src/node-runtime/{Cargo.lock,tests/interrupted_count.rs}
d=work/root3927src
mkdir -p "$d/node-runtime"
for dir in src/*; do
    if [[ $dir != src/node-runtime && ! -e $d/${dir##*/} ]]; then ln -s "$PWD/$dir" "$d/"; fi
done
cp -r src/node-runtime/{Cargo.toml,Cargo.lock,src,tests} "$d/node-runtime/"
if [[ ! -e $d/node-runtime/vendor ]]; then ln -s "$PWD/src/node-runtime/vendor" "$d/node-runtime/"; fi
if [[ ${1:-} == base ]]; then
    git show 5989fcaea63c1a7e79a3f5b99af45693ca2cf7df:src/node-runtime/src/cli.rs >"$d/node-runtime/src/cli.rs"
fi
sha256sum "$d/node-runtime/src/cli.rs"
cargo test --locked --offline --manifest-path "$d/node-runtime/Cargo.toml" --target-dir work/runtime --test interrupted_count --test root_long_miss --test child_scope --test profile_occurrences --test missing_root_chain -- --test-threads=1 --nocapture
