#!/bin/bash
set -eu
root=work/p19/reader
p=research/work-items/RE-012-node115-file-mod-time-tracker
mkdir -p "$root"
if ! test -d "$root/base"; then cp -r "$p"/{base,harness} "$root/"; fi
src="$root/harness/src/main.rs"
sed 's/pub value: f64, pub flag: bool/pub dry_run: bool, pub latency_ema_jail_threshold: f64/g;s/LatencyJail/HeartbeatJailingConfig/g' "$p/harness/src/main.rs" >"$src"
export RUSTFLAGS='-C save-temps'
target="$root/$1"
for stage in default depth wrong family vector; do
  opts=()
  if test "$stage" != default; then opts=(--features serde_json/unbounded_depth); fi
  if test "$stage" = wrong; then sed -i 's/latency_ema_jail_threshold/latency_ema_jail_thresholds/' "$src"; fi
  if test "$stage" = family; then
    sed -i 's/latency_ema_jail_thresholds/latency_ema_jail_threshold/;/^fn main() {/a\    readers();' "$src"
    cat "$(dirname "$0")/family.rs" >>"$src"
  fi
  if test "$stage" = vector; then sed -i 's/::<String>/::<Vec<[u8; 20]>>/' "$src"; fi
  cargo +1.95.0 build --offline --locked --release -j3 --manifest-path "$root/harness/Cargo.toml" --target-dir "$target" "${opts[@]}" --message-format=json >"$target.json"
  out="$target/$stage"
  mkdir -p "$out"
  bin=$(python3 -c 'import json,sys; print(next(r["filenames"][0] for r in map(json.loads,open(sys.argv[1])) if r.get("executable") and r["target"]["name"]=="tracker-harness"))' "$target.json")
  prefix=$(find "$target/release/deps" -samefile "$bin" | head -1)
  test -n "$prefix"
  cp "$prefix".tracker_harness.*.rcgu.o "$out/"
done
