#!/usr/bin/env bash
# MIT. Fourth part of the fees unwind packet (2026-12-23): the windows registered after the third part.
# Harness windows: python3 -B $P/unwind.py --build --new. This script: the state sequence writers (their own
# build.sh with mode and unit count) and four packets that build with their own scripts. Each target directory is
# fed to the ledger with unwind.py --new --objects; the binding rule is unchanged. Run from the repository root.
# FEES_UNWIND_WORK (default work/fees-unwind) holds the ledger, W4 (default work/fees-unwind4) the build output.
set -u
P=research/work-items/RE-004-node115-fees-unwind
W=research/work-items
O=${W4:-work/fees-unwind4}
mkdir -p $O
O=$(cd "$O" && pwd)
feed() { python3 -B $P/unwind.py --new --objects "$1" "$2" | tail -n 1; }
for x in "state 6" "state 16" "exchange 6"; do
    set -- $x
    bash $W/RE-002-node115-state-sequence-writers/build.sh $O/ssw-$1-$2 $1 $2 > $O/ssw-$1-$2.log 2>&1
    echo "ssw $1 $2 rc=$?"; feed ssw-$1-$2 $O/ssw-$1-$2/objects
done
bash $W/RE-004-i3913-fees-row-prelink-inline/build.sh > $O/row-prelink.log 2>&1; echo "row-prelink rc=$?"
feed row-prelink work/fees-row-prelink
bash $W/RE-004-fees-tracker-readers/build.sh $O/tracker-readers > $O/tracker-readers.log 2>&1; echo "tracker-readers rc=$?"
feed tracker-readers $O/tracker-readers
bash $W/RE-004-fees-user-parent/build.sh > $O/user-parent.log 2>&1; echo "user-parent rc=$?"
feed user-parent work/fees-parent-inline/day
{ python3 -B $W/RE-009-i3923-abci-referral-sequence/rebuild.py $O/ref --fetch && python3 -B $W/RE-009-i3923-abci-referral-sequence/rebuild.py $O/ref; } > $O/ref.log 2>&1
echo "referral-sequence rc=$?"; feed referral-sequence $O/ref
for x in "fees-update-triplets triplets update" "fees-schedule-acceptance schedule schedule"; do
    set -- $x
    bash $W/RE-004-$1/build.sh $O/$2 > $O/$2.log 2>&1; echo "$2 rc=$?"
    feed $2-$3-a $O/$2/$3-a; feed $2-$3-b $O/$2/$3-b
done
bash $W/RE-004-node115-agy-fees-day-parent/build.sh > $O/day-parent.log 2>&1; echo "day-parent rc=$?"
for r in a b; do mkdir -p $O/dp-$r; cp work/agy-fees-day-parent/$r/out/*.o $O/dp-$r/; feed day-parent-$r $O/dp-$r; done
H=$PWD/$W/RE-002-node115-trading-state-encoders/harness
(cd $H && CARGO_TARGET_DIR=$O/tse RUSTFLAGS="-C save-temps" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
    cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu) > $O/tse.log 2>&1
echo "trading-state rc=$?"; feed trading-state-16 $O/tse/x86_64-unknown-linux-gnu/release
B=$W/RE-004-node115-open-order-row; D=$O/debit; mkdir -p $D/src $D/o
cp $B/Cargo.toml $B/Cargo.lock $D/; { cat $B/src/lib.rs; echo; cat $W/RE-009-node115-abci-signer-debit/debit.rs; } > $D/src/lib.rs
(cd $D && CARGO_TARGET_DIR=$PWD/target cargo +1.95.0 build --release --locked --lib --offline -j 3 && cd o && ar x ../target/release/libopen_order_row.rlib) > $O/debit.log 2>&1
echo "signer-debit rc=$?"; feed signer-debit $D/o
E=$W/RE-004-node115-stream-e1-fees-book-logic-wave2-byte-matches; mkdir -p $O/e1
rustc +1.95.0 --edition=2021 --crate-name e1_stubs --crate-type=rlib -C opt-level=3 $E/stubs.rs -o $O/e1/libe1_stubs.rlib
rustc +1.95.0 --edition=2021 --crate-name e1_s19_pic --crate-type=lib -C opt-level=3 -C overflow-checks=yes -C lto=thin \
    --emit=obj --extern e1_stubs=$O/e1/libe1_stubs.rlib -L dependency=$O/e1 $E/lib_pic.rs -o $O/e1/pic.o
echo "stream-e1 rc=$?"; feed stream-e1-pic $O/e1
mkdir -p $O/lw6
rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu --crate-type=lib -C opt-level=3 -C overflow-checks=true \
    -C codegen-units=1 --emit=obj $W/RE-009-i3923-abci-exchange-locus-wave6/exchange_locus_wave6.rs -o $O/lw6/lw6.o
echo "locus-wave6 rc=$?"; feed locus-wave6 $O/lw6
mkdir -p $O/obj; export PATH=$PWD/$P/collect_rustc:$PATH
for x in cached-fee-state indexed-fee-credit reward-rows reward-writer owned-fee-scaling; do
    rm -rf $O/obj/$x; COLLECT=$O/obj/$x python3 -B $W/RE-004-node115-$x/verify.py > $O/obj/$x.log 2>&1
    echo "$x rc=$? objects=$(ls $O/obj/$x 2>/dev/null | wc -l)"; feed $x $O/obj/$x
done
mkdir -p $O/exact
for x in perp-quote spot-quote register-referrer; do
    CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked --offline \
        --manifest-path $W/RE-004-node115-fees-$x-exact/harness/Cargo.toml --target-dir $O/exact/$x > $O/exact/$x.log 2>&1
    echo "$x rc=$?"; feed $x-exact $O/exact/$x/release
done
mkdir -p $O/rw/obj
(cd $W/RE-004-node115-owned-fee-scaling && cargo +1.95.0 build --release --offline --locked --target-dir $O/rw/t) > $O/rw/b.log 2>&1
L=$(ls $O/rw/t/release/deps/libtikv_jemallocator-*.rlib)
rustc +1.95.0 --crate-type=lib --crate-name=fees_probe --edition=2021 --emit=obj --out-dir $O/rw/obj -Copt-level=3 \
    -Coverflow-checks=on -Ccodegen-units=16 -L dependency=$O/rw/t/release/deps --extern tikv_jemallocator=$L \
    $W/RE-004-node115-reward-writer/probe.rs
echo "reward-writer by hand rc=$?"; feed reward-writer $O/rw/obj
(cd src/node115-fees/segments && CARGO_TARGET_DIR=$O/segpie RUSTFLAGS="-C save-temps -Crelocation-model=pie" \
    cargo +1.95.0 build --release --locked --offline -j3) > $O/segpie.log 2>&1
echo "b-segments pie rc=$?"; feed b-segments-pie $O/segpie/release
CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked --offline \
    --manifest-path $W/RE-004-node115-fees-distribution-exact/harness/Cargo.toml --target-dir $O/exact/distribution \
    > $O/exact/distribution.log 2>&1
echo "distribution rc=$?"; feed distribution-exact $O/exact/distribution/release
