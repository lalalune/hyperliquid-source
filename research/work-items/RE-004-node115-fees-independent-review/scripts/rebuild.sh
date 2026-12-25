#!/bin/bash
# Review rebuilds: one build per packet of the sample and of every core function, from the committed sources.
# Nothing is fetched (--offline). Usage: rebuild.sh [name...]   Output: work/rb/<name>/
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"; W=$PWD/research/work-items; RB=$PWD/work/rb; mkdir -p $RB
[ -e work/pr/src ] || ln -s ../../src work/pr/src
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 CARGO_NET_OFFLINE=true
V0="-C save-temps -C symbol-mangling-version=v0"
c() { # name manifest-dir rustflags extra...
  local n=$1 d=$2 f=$3; shift 3
  [ ${#want[@]} -gt 0 ] && [[ ! " ${want[*]} " == *" $n "* ]] && return
  mkdir -p $RB/$n; ( cd $d && RUSTFLAGS="$f" cargo +1.95.0 build --release --offline --locked --target-dir $RB/$n "$@" ) >$RB/$n.log 2>&1
  echo "$n exit $? $(du -sm $RB/$n | cut -f1)MB"; find $RB/$n -name '*.bc' -delete
}
r() { local n=$1 s=$2; shift 2
  [ ${#want[@]} -gt 0 ] && [[ ! " ${want[*]} " == *" $n "* ]] && return
  mkdir -p $RB/$n; rustc +1.95.0 --edition=2021 --crate-type=lib --emit=obj "$@" -o $RB/$n/out.o $s >$RB/$n.log 2>&1; echo "$n exit $?"; }
want=("$@")
c perp $W/RE-004-node115-fees-perp-quote-exact/harness "-C save-temps"
c spot $W/RE-004-node115-fees-spot-quote-exact/harness "-C save-temps"
c referrer $W/RE-004-node115-fees-register-referrer-exact/harness "-C save-temps" --bin roots
c distribution work/pr/research/work-items/RE-004-node115-fees-distribution-exact/harness "-C save-temps"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 c triplets $W/RE-004-fees-update-triplets/harness "-C save-temps"
c wsthin $W/RE-001-node115-first-party-ws-thinlto-wave1-census/harness "-C save-temps"
c statevis $W/RE-004-node115-fee-state-visitors/harness "$V0"
c json1 $W/RE-002-node115-elf-json-struct-readers "$V0 -Clinker=true"
c json2 $W/RE-002-node115-elf-json-struct-readers "$V0 -Clinker=true" --features second
c serde3m $W/RE-001-node115-first-party-serde-wave3-census/harness_main "-C save-temps"
c serde3a $W/RE-001-node115-first-party-serde-wave3-census/harness_aliases "-C save-temps"
c serde2 $W/RE-001-node115-first-party-serde-wave2-census/harness "-C save-temps"
for x in a b c; do c refstate_$x $W/RE-004-node115-fee-referrer-state/harness/$x "$V0"; done
c ser4 $W/RE-001-node115-first-party-serialize-wave4-census/harness "-C save-temps"
c ser2 $W/RE-001-node115-first-party-serialize-wave2-census/harness "-C save-temps"
c exstate $W/RE-010-node115-exchange-state-serializers/harness "$V0"
c exbook $W/RE-008-alt-exchange-book-records/harness "$V0"
c sweep $W/RE-004-node115-daily-fee-sweep-twins "-C save-temps"
r rmp1 $W/RE-004-i3913-fees-rmp-serializers-wave1/fees_rmp_serializers_wave1.rs -Copt-level=3 -Coverflow-checks=true -Ccodegen-units=1
r rmp2 $W/RE-004-i3913-fees-rmp-serializers-wave2/fees_rmp_serializers_wave2.rs -Copt-level=3 -Coverflow-checks=true -Ccodegen-units=1
r defaults $W/RE-004-node115-defaults-and-chain-next/lib.rs -Copt-level=3 -Coverflow-checks=on
r ordercap src/node115-fees/src/open_order_cap.rs -Copt-level=3 -Coverflow-checks=on
echo done
