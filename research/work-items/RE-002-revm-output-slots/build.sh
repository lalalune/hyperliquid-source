#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
for v in v1 v0 zero split; do
 d=work/i17default$v
 args=()
 if [ "$v" = split ]; then
  d=work/i17wrapv1
  v=v1
  args=(--config 'profile.release.package.revm-precompile.codegen-units=15')
 fi
 mkdir "$d" "$d/src"
 cp work/i16$v/Cargo.{toml,lock} "$d/"
 sed -i 's/zforks_zf1/revm_output_probe/g' "$d"/Cargo.{toml,lock}
 cp "$p/probe.rs" "$d/src/main.rs"
 for pass in a b;do
  touch "$d/src/main.rs"
  cargo +1.95.0 build --manifest-path "$d/Cargo.toml" --target-dir work/i16b --release --offline --locked "${args[@]}" --message-format=json >"$d/$pass.json"
  folder=$d/$pass
  mkdir "$folder"
  key=$(python3 -c 'import sys,json; row,=[r for r in map(json.loads,sys.stdin) if r.get("executable") and r["target"]["name"]=="revm_output_probe"]; assert not row["fresh"];print(row["executable"])' <"$d/$pass.json")
  exe=$(find work/i16b/release/deps -samefile "$key" -name 'revm_output_probe-*' -print)
  test -f "$exe"
  cp "$exe".revm_precompile-*.o "$folder/"
  echo "$folder $exe"
 done
done
