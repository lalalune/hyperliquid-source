#!/usr/bin/env bash
# Build the RE-010-alt-action-serializers harness in five of the settings of its rebuild.py BUILDS (same fixed path, rustc 1.95.0, offline, -C save-temps). Usage: build.sh <out dir>; each setting goes to <out>/b<key>.
set -u
out=${1:?pass an output directory}
mkdir -p "$out"
F=/tmp/node115-re010-action-serializers
ln -s "$PWD" "$F" || exit 1
for cfg in "u24::24" "u3::3" "u3-sep-inl:separate-unit,inline-maps:3" "u16-inl:inline-maps:16" "u4-sep:separate-unit:4"; do
  key=${cfg%%:*}; rest=${cfg#*:}; feat=${rest%%:*}; units=${rest##*:}
  if RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/b$key" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$units \
     cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
     --manifest-path $F/research/work-items/RE-010-alt-action-serializers/harness/Cargo.toml --features "$feat" > "$out/b$key.log" 2>&1
  then echo "ok $key"; else echo "FAILED $key"; fi
done
rm "$F"
