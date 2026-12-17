#!/bin/sh
set -eu
base=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
mkdir "$1"
cd "$1"
rustc +1.95.0 -Vv
set -- --edition 2021 -C opt-level=3 -C overflow-checks=yes -C codegen-units=1 --emit=obj,link
rustc +1.95.0 "$@" "$base/pair115.rs"
mkdir control
rustc +1.95.0 "$@" --cfg no_receiver --out-dir control "$base/pair115.rs"
sha256sum pair115 pair115.o control/pair115 control/pair115.o
