#!/usr/bin/env bash
# build.sh SRC OBJ: build every variant-probe-h2 configuration of builds.txt from SRC/<variant>
# and hard-link the post-ThinLTO objects into OBJ/<configuration>/. OBJ must not exist.
set -euo pipefail
src=$(realpath "$1"); mkdir "$2"; obj=$(realpath "$2"); here=$(dirname "$(realpath "$0")")
export CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps"
while read -r label; do
  IFS=- read -r variant probe h2 <<<"$label"
  t=$src/target-$variant; mkdir -p "$t"; touch "$t/stamp"; sleep 1
  (cd "$src/$variant"; CARGO_TARGET_DIR=$t cargo +1.95.0 build --release --locked --offline \
    --config "profile.release.package.hl_hf_probe.codegen-units=$probe" \
    --config "profile.release.package.h2.codegen-units=$h2" 2>&1 | tail -1)
  mkdir "$obj/$label"
  find "$t/release/deps" -name 'hl_hf_probe-*.rcgu.o' ! -name '*thin-lto-after*' -newer "$t/stamp" -exec ln {} "$obj/$label/" \;
done <"$here/builds.txt"
