set -eu
rustc -V
cargo -V
sha256sum src/node-runtime/{Cargo.lock,src/cli.rs,tests/root_long_miss.rs}
d=work/root3927src
mkdir -p "$d/node-runtime"
for dir in src/*; do
    if [[ $dir != src/node-runtime && ! -e $d/${dir##*/} ]]; then ln -s "$PWD/$dir" "$d/"; fi
done
cp -r src/node-runtime/{Cargo.toml,Cargo.lock,src,tests} "$d/node-runtime/"
if [[ ! -e $d/node-runtime/vendor ]]; then ln -s "$PWD/src/node-runtime/vendor" "$d/node-runtime/"; fi
cargo test --offline --manifest-path "$d/node-runtime/Cargo.toml" --target-dir work/runtime --test root_long_miss --test child_scope --test profile_occurrences --test missing_root_chain -- --test-threads=1 --nocapture
