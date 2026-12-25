#!/bin/sh
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
cp probe.rs "$tmp/probe.rs"
(cd "$tmp" && rustc +1.95.0 --target x86_64-unknown-linux-gnu --edition=2021 --crate-type staticlib --emit=obj \
  -Copt-level=3 -Clto=thin -Ccodegen-units=1 -Csave-temps probe.rs)
python3 sched.py --extract "$tmp"/probe.probe.*-cgu.0.rcgu.o
rm -rf "$tmp"
