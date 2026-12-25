set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
cp probe.rs "$tmp/probe.rs"
(cd "$tmp" && rustc +1.95.0 --target x86_64-unknown-linux-gnu --edition=2021 --crate-type staticlib --emit=obj \
  -Copt-level=3 -Clto=thin -Ccodegen-units=2 -Csave-temps probe.rs)
cp "$tmp"/probe.probe.*-cgu.0.rcgu.o probe.o
cp "$tmp"/probe.probe.*-cgu.1.rcgu.o probe-cgu1.o
rm -rf "$tmp"
