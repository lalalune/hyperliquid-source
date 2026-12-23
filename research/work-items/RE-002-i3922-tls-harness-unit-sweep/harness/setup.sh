set -eu
cd "$(dirname "$0")"
(cd ../../RE-002-i3929-hyper-fork-tls-tracing-log-census/harness && cargo +1.95.0 fetch --locked)
src=$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/hyper-0.14.16 | head -1)/..
rm -rf hyper-fork hyper-tls-fork
cp -r "$src/hyper-0.14.16" hyper-fork
cp -r "$src/hyper-tls-0.5.0" hyper-tls-fork
chmod -R u+w hyper-fork hyper-tls-fork
rm -f hyper-fork/Cargo.lock hyper-fork/.cargo-ok hyper-fork/Cargo.toml.orig hyper-fork/.cargo_vcs_info.json hyper-tls-fork/Cargo.lock hyper-tls-fork/.cargo-ok hyper-tls-fork/Cargo.toml.orig hyper-tls-fork/.cargo_vcs_info.json
(cd hyper-fork && patch -p1 < ../hyper-fork.patch)
