#!/bin/sh
# build.sh OUT [NAME...]: build the harnesses of the packets that hold the using functions, offline, for x86_64-unknown-linux-gnu,
# and write OUT/facts/NAME.json (functions of users.json that equal #115 outside their fields, and the data sections they name).
# One target folder at a time, deleted after use. No link runs (linker=true) and nothing built here is run.
set -e
here=$(cd "$(dirname "$0")" && pwd); R=$(cd "$here" && git rev-parse --show-toplevel); W=$R/research/work-items
mkdir -p "$1/facts" "$1/logs"; OUT=$(cd "$1" && pwd); shift
[ $# -gt 0 ] || set -- cache arb b1 b3 b7 b14 b17 b22 w7 finish vsign wsign freeze prune disp json2 event wd3 state ser5 small2 small3 evt wun jsonrec2
T=x86_64-unknown-linux-gnu
STD=--remap-path-prefix=$(rustc +1.95.0 --print sysroot)/lib/rustlib/src/rust=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860
VEND="--config source.crates-io.replace-with=\"vendored\" --config source.vendored.directory=\"$R/src/node-runtime/vendor\""
# Cargo's override for a crate with links = "jemalloc": the C build does not run (the C library is not used here), and "prefixed" is
# the cfg its build script emits. Without it the allocator symbols are plain malloc/free and LLVM treats them as builtins.
JE="--config target.$T.jemalloc.rustc-link-lib=[\"jemalloc\"] --config target.$T.jemalloc.rustc-cfg=[\"prefixed\"]"
INDEXMAP=--remap-path-prefix=$R/src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0=/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap
export CARGO_INCREMENTAL=0
c() { d=$1; sub=$2; shift 2; (cd "$d" && cargo +1.95.0 $CFG $JE "$sub" --offline --locked --target $T "$@"); }
r() { rustc +1.95.0 --target $T --edition=2021 -Copt-level=3 -Coverflow-checks=yes "$@"; }
for n in "$@"; do
  o=$OUT/target; rm -rf "$o"; mkdir -p "$o/x"
  (export CARGO_TARGET_DIR=$o; CFG=""; X="-- -Csave-temps -Clinker=true"; S="-Csave-temps -Clinker=true"; case $n in
  cache) c $W/RE-011-node115-agy-bridge-batch1/cache_lookup rustc --release --lib $X;;
  arb) c $W/RE-001-i3917-bridge-arbitrum-contract-registry/probe rustc --release --lib $X -Csymbol-mangling-version=v0 "$STD";;
  b1) c $R/src/bridge build --release; L=$o/$T/release
      cd $R; r --crate-type=rlib -Crelocation-model=pie -Ccodegen-units=1 --emit=obj --extern bridge=$L/libbridge.rlib -L dependency=$L/deps \
        -L dependency=$o/release/deps research/work-items/RE-011-node115-bridge-identity-batch-1/probe.rs -o $o/x/probe.o;;
  b3) c $W/RE-011-node115-bridge-identity-batch-3 rustc --release --lib $X;;
  b7) c $W/RE-011-node115-bridge-identity-batch-7 rustc --release --lib $X -Cllvm-args=-no-stack-coloring;;
  b14) CFG=$VEND; for f in "" "--features direct-float" "--features general-pruned"; do
         c $W/RE-011-node115-bridge-identity-batch-14 rustc --release --lib $f -- --emit=obj -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1; done;;
  b17) CFG=$VEND; c $W/RE-011-node115-bridge-identity-batch-17 rustc --release --lib $X -Cllvm-args=-import-instr-limit=70;;
  b22) c $W/RE-011-node115-bridge-identity-batch-22 rustc --release --lib $X;;
  w7) c $W/RE-011-i3917-bridge-fde-wave7/bridge_w7_harness rustc --release -p main_stub --bin w7_split $X -Ccodegen-units=16 \
        -Cllvm-args=-inline-threshold=225 -Cllvm-args=-import-instr-limit=72;;
  finish) c $W/RE-011-i3917-bridge-deposit-finish rustc --release --lib $X -Crelocation-model=pie -Cllvm-args=-import-instr-limit=40 --emit=obj;;
  vsign) c $W/RE-011-i3917-bridge-validator-set-sign rustc --release --lib $X -Cllvm-args=-import-instr-limit=60;;
  wsign) c $W/RE-011-i3917-bridge-withdrawal-sign rustc --release --lib $X -Cllvm-args=-import-instr-limit=40;;
  freeze) c $W/RE-011-i3917-freeze-height-10e8 rustc --release --lib $X "$STD";;
  prune) export RUSTFLAGS="$INDEXMAP"; c $W/RE-011-i3917-bridge-statistics-prune rustc --release --lib $X;;
  disp) c $W/RE-001-i3917-bridge-request-dispatcher/probe rustc --release --lib $X;;
  json2) export RUSTFLAGS="$S -Csymbol-mangling-version=v0"
      c $W/RE-010-i3917-bridge2-json-reader/harness build --profile units12 --features second -p alt_trading_json_decode_bin;;
  event) export RUSTFLAGS="$S -Csymbol-mangling-version=v0"; c $W/RE-010-i3917-bridge-event-writer/harness build --release -p bridge_events_bin;;
  wd3) export RUSTFLAGS="$S"; c $W/RE-001-i3925-vaults-withdraw3/harness build --release;;
  state) export RUSTFLAGS="$S"; c $W/RE-001-i3917-bridge-abi-and-state-serialize/harness_state build --release;;
  ser5) export RUSTFLAGS="$S"; c $W/RE-001-node115-first-party-serialize-wave5-census/harness build --release;;
  small2|small3) k=${n#small}; r --crate-type=bin --crate-name=stream_f_w${k}_small -Crelocation-model=pie -Ccodegen-units=1 --emit=obj \
        -o $o/x/small.o $W/RE-015-node115-stream-f-logic-wave$k-byte-matches/small.rs;;
  evt) r --crate-name event_type -Clto=thin $S -o $o/x/event_type "$here/event_type.rs";;
  wun) CFG=$VEND; python3 -B "$here/sources.py" withdrawal $o/stake; c $o/stake rustc --release -- --emit=obj -Csave-temps;;
  jsonrec2) j=$R/work/json-records-harness; mkdir -p $R/work; python3 -B "$here/sources.py" records $j
      c $j rustc --release $X -Csymbol-mangling-version=v0 -Ccodegen-units=2 --cfg=cent --cfg=lev; rm -rf "$j";;
  *) echo "unknown $n"; exit 2;; esac) > "$OUT/logs/$n" 2>&1 || { echo "BUILD FAILED $n"; tail -4 "$OUT/logs/$n"; exit 1; }
  python3 -B "$here/facts.py" extract "$OUT" "$n" "$o"; rm -rf "$o"
done
