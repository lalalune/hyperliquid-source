set -eu
cd "$(dirname "$0")"
rm -rf hyper-fork
tar xzf "$(ls "${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/hyper-0.14.16.crate | head -1)"
mv hyper-0.14.16 hyper-fork
patch -p1 -s -d hyper-fork < ../../RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch
