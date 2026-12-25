#!/bin/bash
# build.sh OUT [NAME...]: compile the sources that sources.py writes, with rustc 1.95.0 for x86_64-unknown-linux-gnu, offline, each with the
# flags of the packet that matched it, and copy the objects to OUT/NAME. Set CARGO_TARGET_DIR. Nothing is linked and nothing is run.
H=$(cd "$(dirname "$0")" && pwd); T=$CARGO_TARGET_DIR; X=x86_64-unknown-linux-gnu; O=$1; shift; S=$T/sources; D=$T/$X/release/deps
mkdir -p "$S" "$O"; export CARGO_INCREMENTAL=0 CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=$H/keep-objects.sh KEEP_OBJECTS=$T/kept
J=(--config "target.$X.jemalloc.rustc-link-lib=[\"jemalloc\"]" --config "target.$X.jemalloc.rustc-cfg=[\"prefixed\"]")
C=(cargo +1.95.0 rustc --release --offline --target $X "${J[@]}")
R=(rustc +1.95.0 --target=$X --edition=2021 --emit=obj -Copt-level=3 -Coverflow-checks=on)
# The first-party paths below a source folder are recorded from l1/ and base/ on, as in #115.
export RUSTFLAGS="--remap-path-prefix=src/l1=l1 --remap-path-prefix=src/base=base --remap-path-prefix=l1_map/src/l1=l1 --remap-path-prefix=fees/src/l1=l1"
rustc +1.95.0 --version
keep() { # keep NAME CRATE...: the objects of these crates
  local n=$1 c f; shift
  for c in "$@"; do for f in "$T/kept/$c"[-.]*.o "$D/$c"-*.o; do [ -f "$f" ] || continue; case $f in *.std-*|*.core-*|*.alloc-*|*.compiler_builtins*|*.gimli-*|*.addr2line-*|*.object-*|*.hashbrown-*|*.rustc_demangle*|*.miniz_oxide*|*.panic_unwind*) ;; *) cp "$f" "$O/$n/";; esac; done; done; }
last() { rm -rf "$D/$1"-*.o "$T/kept"; shift; "${C[@]}" "$@"; }  # keep-objects.sh keeps the objects of the final link
flags() { local f; for f in "$@"; do echo "--cfg $f"; done; }
jemalloc() { ls "$D"/libtikv_jemallocator-*.rlib 2>/dev/null | head -1; }
rc=0
for n in ${@:-$(python3 -B -c "import sys; sys.path.insert(0, '$H'); import sources; print(*sources.ALL)")}; do
  python3 -B "$H/sources.py" "$S" $n > /dev/null || { rc=1; continue; }
  rm -rf "$O/$n"; mkdir -p "$O/$n"; cd "$S/$n"
  case $n in
    volume-folds|referral-total) "${R[@]}" --crate-type=lib lib.rs -o "$O/$n/lib.o";;
    referral-volume) "${R[@]}" --crate-type=lib --crate-name=fees_probe -Ccodegen-units=16 -Cllvm-args=-import-instr-limit=40 --out-dir "$O/$n" lib.rs;;
    stake-delta) "${R[@]}" --crate-type=lib --crate-name=fees_probe -Ccodegen-units=2 --out-dir "$O/$n" lib.rs;;
    owned-scaling) cp "$H/../RE-004-i3913-fees-scaling-location/scaled.o" "$O/$n/";;  # compiled by that packet
    reward-claim)  # the source tree owned-scaling only serves to compile the allocator crate
      if [ -z "$(jemalloc)" ]; then python3 -B "$H/sources.py" "$S" owned-scaling > /dev/null; ( cd "$S/owned-scaling" && "${C[@]}" --bin scale ); fi
      "${R[@]}" --crate-type=lib --crate-name=fees_probe -Ccodegen-units=16 -L "dependency=$D" --extern "tikv_jemallocator=$(jemalloc)" --out-dir "$O/$n" lib.rs;;
    indexed-credit) rm -f "$D"/node115_indexed_fee_credit-*.o; "${C[@]}" --lib -- --emit=obj && keep $n node115_indexed_fee_credit;;
    distribution) last fees_distribution -- && keep $n fees_distribution;;
    rolling-pair) last fees_window_pair --lib -- && keep $n fees_window_pair;;
    rolling-twins) last node115_rolling_window_twins --lib -- && keep $n node115_rolling_window_twins;;
    schedule-request) last roots --bin roots -- && keep $n roots;;
    approve-builder|set-referrer|register-referrer) last roots --bin roots -- && keep $n roots;;
    perp-quote|spot-quote) last node -p node -- && keep $n node;;
    update-triplets) CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 last node -p node -- && keep $n node;;
    reassess) last fees_reassess -- --cfg f0 --cfg f2 --cfg f3 -Csymbol-mangling-version=v0 -Ccodegen-units=5 && keep $n fees_reassess;;
    volume-writer) last fees_volume -- --cfg wl --cfg wv -Csymbol-mangling-version=v0 -Ccodegen-units=16 && keep $n fees_volume;;
    solvency) last node115_fees_solvency_leaf -- -Csymbol-mangling-version=v0 -Ccodegen-units=8 && keep $n node115_fees_solvency_leaf;;
    stake-gate-timed) last fees_stake_gate -- $(flags f0 f1 f2 f3 o0 o1 o2 o3 o4 o5 o6 o7 o8 o9 o10 o11 o12 o13 o14 ra ri sa si vi vn w0) -Csymbol-mangling-version=v0 -Ccodegen-units=8 && keep $n fees_stake_gate;;
    stake-gate-central) last fees_stake_gate -- $(flags f2 f3 o0 o6 o8 o9 o13 vi w0 ra vn sa each) -Csymbol-mangling-version=v0 -Ccodegen-units=2 && keep $n fees_stake_gate;;
    debug-args) mkdir -p "$T/args" && rustc +1.95.0 --target=$X --edition=2021 --crate-name fp_debug_w1 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=16 -Csave-temps -Clinker=/usr/bin/true main.rs -o "$T/args/fp" && cp "$T"/args/*fp_debug_w1*.rcgu.o "$O/$n/";;
  esac || rc=1
  echo "$n: $(ls "$O/$n" | wc -l) objects"
  cd "$H"; rm -rf "$S/$n"
done
exit $rc
