set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
cp probe.rs "$tmp/probe.rs"
(cd "$tmp" && rustc +1.95.0 --target x86_64-unknown-linux-gnu --edition=2021 --crate-type lib --emit=obj \
  -Copt-level=3 -Ccodegen-units=1 probe.rs -o probe.o)
cp "$tmp"/probe.o probe.o
rm -rf "$tmp"
