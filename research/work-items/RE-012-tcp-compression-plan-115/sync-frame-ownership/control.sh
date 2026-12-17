set -eu
w=$(mktemp -d work/sync-control.XXXXXXXX)
mkdir "$w/src"
for dir in src/*; do
    if [[ $dir != src/net-utils ]]; then ln -s "$PWD/$dir" "$w/src/"; fi
done
c=$w/src/net-utils
mkdir "$c"
cp -r src/net-utils/{src,Cargo.toml,Cargo.lock} "$c/"
sed -i 's/Cow::Borrowed(payload)/Cow::Owned(payload.to_vec())/;s/Some(bytes.into_boxed_slice().into_vec())/Some(bytes)/' "$c/src/tcp.rs"
status=0
cargo +1.95.0 test --locked --offline --manifest-path "$c/Cargo.toml" --lib frame_ownership >"$w/results" 2>&1 || status=$?
tail -30 "$w/results"
test "$status" = 101
grep -q '0 passed; 2 failed' "$w/results"
