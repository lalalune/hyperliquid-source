set -eu
repo=$(cd "$(dirname "$0")/../../.." && pwd)
pkt="$repo/research/work-items/RE-012-node115-node-disabler-poll"
out=${1:?usage: build.sh OUT_DIR}
mkdir -p "$out/nrctx/src" "$out/nrdis/src"
out=$(cd "$out" && pwd)
patches() {
  sed -n "/^\[patch.crates-io\]/,/^\[profile/p" "$repo/src/net-utils/Cargo.toml" | grep -v "^\[profile" |
    sed "s#path = \"vendor/#path = \"$repo/src/net-utils/vendor/#; s#path = \"\.\./#path = \"$repo/src/#"
}
printf "[package]\nname = \"nrctx\"\nversion = \"0.1.0\"\nedition = \"2021\"\n" > "$out/nrctx/Cargo.toml"
cp "$pkt/model/ctx.rs" "$out/nrctx/src/lib.rs"
{
  printf "[package]\nname = \"nrdis\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[bin]]\nname = \"nrdis\"\n\n"
  printf "[dependencies]\nnrctx = { path = \"../nrctx\" }\n"
  printf "tokio = { version = \"=1.53.1\", features = [\"time\", \"rt-multi-thread\"] }\n\n"
  printf "[profile.release]\nopt-level = 3\npanic = \"unwind\"\ncodegen-units = %s\n\n" "${CGU:-256}"
  patches
  printf "\n[workspace]\n"
} > "$out/nrdis/Cargo.toml"
cp "$pkt/model/lib.rs" "$out/nrdis/src/lib.rs"
cp "$pkt/model/main.rs" "$out/nrdis/src/main.rs"
cd "$out/nrdis"
cargo +1.95.0 clean --release -p nrdis --offline -q 2>/dev/null || true
RUSTC_BOOTSTRAP=1 RUSTFLAGS="${MODEL_RUSTFLAGS--Zshare-generics=yes}" \
  cargo +1.95.0 rustc --release --offline --bin nrdis -- -C save-temps 2>&1 | grep -E "^(error|warning: unused)" || true
ld -r target/release/deps/nrdis-*.rcgu.o -o "$out/model.o"
echo "$out/model.o"
