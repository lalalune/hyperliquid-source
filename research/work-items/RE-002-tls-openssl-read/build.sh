#!/usr/bin/env bash
set -eu
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
h=research/work-items/RE-002-i3929-hyper-fork-tls-tracing-log-census/harness
for variant in v14 v18 ssl73 tls8; do
 d=work/i21$variant
 test ! -e "$d"
 cp -R "$h" "$d"
 if [ "$variant" != v18 ];then cargo +1.95.0 update --offline --manifest-path "$d/Cargo.toml" -p native-tls --precise 0.2.14;fi
 if [[ "$variant" = ssl73 || "$variant" = tls8 ]];then cargo +1.95.0 update --offline --manifest-path "$d/Cargo.toml" -p openssl --precise 0.10.73;fi
 sha256sum "$d/Cargo.lock"
 units=16
 if [ "$variant" = tls8 ];then units=8;fi
 for pass in a b; do
  touch "$d"/src/*.rs
  cargo +1.95.0 build --manifest-path "$d/Cargo.toml" --release --offline --locked --features hyper/stream --target-dir "work/h$pass" --config "profile.release.package.hl_hf_probe.codegen-units=$units"
  key=$(find work/h$pass/release/deps -name 'hl_hf_probe-*' -samefile work/h$pass/release/hl_hf_probe -print)
  echo "$variant $pass $key"
  mkdir "$d/$pass"
  cp "$key".hl_hf_probe.*.rcgu.o "$d/$pass/"
  if [ "$variant" = ssl73 ] || [ "$variant" = tls8 ] || [ "$variant" = v14 ];then cp "$key".hl_hf_probe-*.rcgu.o "$d/$pass/";fi
 done
done
d=work/i21ssl73
for pass in a b;do
 touch "$d"/src/*.rs
 cargo +1.95.0 build --manifest-path "$d/Cargo.toml" --release --offline --locked --features hyper/stream --target-dir "work/h$pass" --config "profile.release.package.hl_hf_probe.codegen-units=14"
 key=$(find work/h$pass/release/deps -name 'hl_hf_probe-*' -samefile work/h$pass/release/hl_hf_probe -print)
 mkdir "$d/split-$pass"
 cp "$key".hl_hf_probe*.rcgu.o "$d/split-$pass/"
done
d=work/i21ssl73
for pass in a b;do
 touch "$d"/src/*.rs
 cargo +1.95.0 build --manifest-path "$d/Cargo.toml" --release --offline --locked --features hyper/stream --target-dir "work/h$pass" --config "profile.release.package.hl_hf_probe.codegen-units=3"
 key=$(find work/h$pass/release/deps -name 'hl_hf_probe-*' -samefile work/h$pass/release/hl_hf_probe -print)
 mkdir "$d/inner-$pass"
 cp "$key".hl_hf_probe*.rcgu.o "$d/inner-$pass/"
done
