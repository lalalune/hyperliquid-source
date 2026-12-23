#!/bin/bash
# build.sh OUT [BUILD...]: compile the harnesses named in builds.tsv. Static objects only, nothing is run.
# OUT is two levels below the repository root (work/units), because a patched harness is copied to OUT/NAME-src/h
# and keeps its relative vendor paths. Objects are written before the final link, which may fail for want of the
# _rjem_* allocator symbols.
set -uo pipefail
root=$PWD; p=research/work-items/RE-005-node115-serialization-keyed-map-visitors; out=$1; shift
export CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
while IFS=$'\t' read -r name crate harness units patch features; do
  [ "$name" = build ] && continue
  [ $# -eq 0 ] || [[ " $* " == *" $name "* ]] || continue
  t=$root/$out/target; h=research/work-items/$harness; rm -rf "$out/$name"; mkdir -p "$out/$name"
  if [ "$patch" != - ]; then
    h=$out/$name-src/h; rm -rf "$h"; mkdir -p "$out/$name-src"; cp -r "research/work-items/$harness" "$h"
    (cd "$h" && patch -s -p1 <"$root/$p/$patch") || exit 1
  fi
  u=(--config "profile.release.codegen-units=$units"); [[ $units != crate:* ]] || u=(--config "profile.release.package.$crate.codegen-units=${units#crate:}")
  [ "$features" = - ] || u+=(--features "$features")
  cargo +1.95.0 build -j "${JOBS:-4}" --release --locked --offline --target x86_64-unknown-linux-gnu \
    --manifest-path "$h/Cargo.toml" --target-dir "$t" "${u[@]}" >"$out/$name.log" 2>&1
  find "$t/x86_64-unknown-linux-gnu/release/deps" -name "*_bin-*.$crate-*.rcgu.o.rcgu.o" -exec ln -f -t "$out/$name" {} +
  find "$t/x86_64-unknown-linux-gnu" \( -name '*.o' -o -name '*.bc' \) -delete; rm -rf "$out/$name-src"
  echo "$name $(ls "$out/$name" | wc -l)"
done <"$p/builds.tsv"
