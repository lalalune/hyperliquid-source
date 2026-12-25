#!/bin/bash
# Second part of the review rebuilds: packets with their own build recipe, sources of copied windows, and one harness whose
# crate serde_path_to_error 0.1.20 is neither in the repository nor in the offline cargo cache (built with the vendored 0.1.17).
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"; ROOT=$PWD; W=$PWD/research/work-items; RB=$PWD/work/rb
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 CARGO_NET_OFFLINE=true
t() { local n=$1; shift; mkdir -p $RB/$n; ( "$@" ) >$RB/$n.log 2>&1; echo "$n exit $?"; find $RB/$n -name '*.bc' -delete; }
json() { rm -rf $RB/json1 $RB/json2; bash $W/RE-002-node115-elf-json-struct-readers/build.sh $RB/json1; }
serdeb() { BUILDS="rmp+content:16" bash $W/RE-002-node115-serde-family-b/build.sh $RB/serdeb; }
evm() { cd $W/RE-008-alt-spot-evm-outcome/harness; RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build --release --offline --locked --target-dir $RB/evm; }
twins() { cd $W/RE-004-node115-rolling-window-twins; RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked --target-dir $RB/twins; }
rustc_dep() { local n=$1 src=$2; shift 2; local r=$RB/$n libs=$RB/$n/release/deps args=()
  cargo +1.95.0 build --offline --locked --release -p token_info_bin --manifest-path $W/RE-004-node115-token-info-writers/harness/Cargo.toml --target-dir $r
  for d in serde serde_json tikv_jemallocator chrono rmp_serde; do f=($libs/lib$d-*.rlib); args+=(--extern $d=${f[0]}); done
  mkdir -p $r/out; rustc +1.95.0 --edition 2021 -O -Coverflow-checks=yes -L dependency=$libs "${args[@]}" -Ccodegen-units=16 -Clto=thin -Csave-temps "$@" --out-dir $r/out $src; }
uservol() { local p=$W/RE-001-node115-residual-user-volumes d=$ROOT/work/uservol; rm -rf $d; mkdir $d; cp $p/Cargo.toml.in $d/Cargo.toml; cp $p/Cargo.lock $d/; cp -R $p/src $d/
  # The recipe expects a directory two levels below the root, as here.
  sed -i 's#"\.\./\.\./src#"'$ROOT'/src#' $d/Cargo.toml
  cd $d; RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc --offline --locked --release --target-dir $RB/uservol -- -Copt-level=3 -Ccodegen-units=3 -Cllvm-args=-import-instr-limit=100; }
expecting() { rustc +1.95.0 --edition=2021 --crate-type=rlib --crate-name=node115_first_party_byte_census -C opt-level=3 -C overflow-checks=yes --emit=obj -o $RB/expecting/a.o src/node115-first-party-byte-census/src/lib.rs
  rustc +1.95.0 --edition=2021 --crate-name fp_debug_w1 -C opt-level=3 -C overflow-checks=yes -C lto=thin -C save-temps --out-dir $RB/expecting $W/RE-001-node115-first-party-debug-wave1-census/main.rs; }
serde3() { local v=$W/RE-002-node115-p11-path-to-error-wrap/vendor/serde_path_to_error-0.1.17
  for h in main aliases; do local d=$ROOT/work/serde3-$h; rm -rf $d; cp -R $W/RE-001-node115-first-party-serde-wave3-census/harness_$h $d; python3 -c "import re;p='$d/Cargo.lock';s=open(p).read();s=re.sub(r'(name = .serde_path_to_error.\nversion = )\S+\nsource = \S.*\nchecksum = .*\n',r'\1\"0.1.17\"\n',s);open(p,'w').write(s)"
    sed -i 's#^serde_path_to_error = .*#serde_path_to_error = { path = "'$v'" }#' $d/Cargo.toml
    ( cd $d; RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --target-dir $RB/serde3$h ) || echo FAILED $h; done; }
if [ $# -gt 0 ]; then for x in "$@"; do t $x $x; done; exit; fi
t json1 json; t serdeb serdeb; t evm evm; t twins twins
t dayrates rustc_dep dayrates $W/RE-004-node115-fees-day-rates/daily.rs --crate-name daily
t refrow rustc_dep refrow $W/RE-004-fees-referrer-row/referrer.rs --crate-name user -Cllvm-args=-inline-threshold=200 -Csymbol-mangling-version=v0 -Cllvm-args=-inlinecold-threshold=120 -Cllvm-args=-unswitch-threshold=150
t uservol uservol; t expecting expecting; t serde3 serde3; echo done
