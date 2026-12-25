#!/usr/bin/env bash
# Build the RE-010-alt-action-deserializers harness in the five codegen-unit settings of its rebuild.py UNITS (same fixed path, rustc 1.95.0, offline, -C save-temps). Usage: build.sh <out dir>; each setting goes to <out>/b<key>, pruned to its object files; an existing <out>/b<key> is kept.
set -u
out=${1:?pass an output directory}
mkdir -p "$out"
F=/tmp/node115-re010-action-deserializers
ln -s "$PWD" "$F" || exit 1
for cfg in "u24::24" "u3::3" "u3-sep-inl:separate-unit,inline-maps:3" "u16-inl:inline-maps:16" "u4-sep:separate-unit:4" "u15::15" "u12::12" "u6::6" "u2::2" "u7-inl:inline-maps:7" "u5-inl:inline-maps:5" "u4-inl:inline-maps:4" "u2-inl:inline-maps:2" "u3-sep:separate-unit:3"; do
  [ -d "$out/b${cfg%%:*}" ] && { echo "kept ${cfg%%:*}"; continue; }
  key=${cfg%%:*}; rest=${cfg#*:}; feat=${rest%%:*}; units=${rest##*:}
  if RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/b$key" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$units \
     cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
     --manifest-path $F/research/work-items/RE-010-alt-action-deserializers/harness/Cargo.toml > "$out/b$key.log" 2>&1
  then echo "ok $key"; find "$out/b$key" -type f ! -path "*/release/deps/*.o" -delete; else echo "FAILED $key"; fi
done
rm "$F"
