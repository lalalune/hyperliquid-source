set -eu
p=research/work-items/RE-002-i3929-p01-hyper-fork-client/harness
n=research/work-items/RE-002-i3929-p01-hyper-fork-near
o=$1;mkdir -p "$o"
cp -R "$p" "$o/harness"
h=$o/harness
src=$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/hyper-0.14.16 | head -1)/..
cp -R "$src/hyper-0.14.16" "$h/hyper-fork"
cp -R "$src/hyper-tls-0.5.0" "$h/hyper-tls-fork"
archive=$(ls "${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/h2-0.3.26.crate | head -1)
echo "81fe527a889e1532da5c525686d96d4c2e74cdd345badf8dfef9f6b39dd5f5e8  $archive" | sha256sum -c -
mkdir "$h/h2"
tar -xf "$archive" --strip-components=1 -C "$h/h2"
chmod -R u+w "$h/hyper-fork" "$h/hyper-tls-fork" "$h/h2"
patch -d "$h/hyper-fork" -p1 < "$p/hyper-fork.patch"
patch -d "$h/hyper-fork" -p1 < "$n/field-order.patch"
patch -d "$h" -p1 < "$n/tls-only-probe.patch"
sed -i 's/^pub async fn client_\(.*_tls\)(/pub async fn client_\1<T>(/' "$h/src/lib.rs"
sed -i 's/_tls(/_tls::<()>(/g' "$h/src/main.rs"
sed -i '/^\[patch.crates-io\]/a h2 = { path = "h2" }' "$h/Cargo.toml"
sed -i '/^name = "h2"$/,/^dependencies = /{ /^source = /d; /^checksum = /d; }' "$h/Cargo.lock"
sed -i 's/    pub fn shutdown(/    #[inline(never)] pub fn shutdown(/' "$h/h2/src/codec/framed_write.rs"
export CARGO_TARGET_DIR="$PWD/$o" RUSTFLAGS="-C save-temps"
cargo +1.95.0 build --manifest-path "$h/Cargo.toml" --locked --offline --release -j4 \
  --config "profile.release.package.hl_hf_probe.codegen-units=5" \
  --config "profile.release.package.h2.codegen-units=8"
