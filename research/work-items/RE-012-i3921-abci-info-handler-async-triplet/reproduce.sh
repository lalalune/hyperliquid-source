#!/usr/bin/env bash
# Rebuild both reproducers of this packet and compare them with the #115 target.
# Run from the repository root: bash research/work-items/RE-012-i3921-abci-info-handler-async-triplet/reproduce.sh
# Needs rustc 1.95.0 (rustup toolchain 1.95.0), objdump, and the authenticated ELF at artifacts/node/115/hl-node.
set -u
P=research/work-items/RE-012-i3921-abci-info-handler-async-triplet
H=research/work-items/RE-015-node115-stream-f-logic-wave3-byte-matches/harness
W=work/ia-triplet-repro
T=$W/target
run() {
  local src=$1 lo=$2 hi=$3 pat=$4
  rm -rf $W/h; mkdir -p $W; cp -r $H $W/h
  cp $P/harness.Cargo.lock $W/h/Cargo.lock
  echo 'async-trait = "=0.1.89"' >> $W/h/mybin/Cargo.toml
  cp $P/$src $W/h/mybin/src/main.rs
  echo "\$ build $src (rustc $(rustc +1.95.0 --version | cut -d" " -f2), codegen-units=256)"
  (cd $W/h && CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256 CARGO_TARGET_DIR=$PWD/../target cargo +1.95.0 build --release --locked 2>&1 | grep -E "^(error|warning: unused)" | head -5)
  local S
  S=$(nm $T/release/mybin | grep -F "$pat" | grep -v drop_in | head -1 | grep -o "17h[0-9a-f]*E")
  echo "\$ python3 $P/cmp.py $lo $hi mybin $S"
  python3 -u $P/cmp.py $lo $hi $T/release/mybin "$S" > $W/diff.txt
  head -1 $W/diff.txt
  echo "differing diff lines: $(grep -c "^[<>]" $W/diff.txt)"
  tail -n +2 $W/diff.txt > $W/$src.diff
}
run reproducer_main.rs 0x2968810 0x2968b3a handle_info
cmp -s $W/reproducer_main.rs.diff $P/comparison.diff && echo "comparison.diff: identical to committed" || echo "comparison.diff: DIFFERS from committed"
run reproducer_inner_main.rs 0x297e360 0x297e5ce 'G$GT$1g'
cmp -s $W/reproducer_inner_main.rs.diff $P/comparison-inner.diff && echo "comparison-inner.diff: identical to committed" || echo "comparison-inner.diff: DIFFERS from committed"
H2=research/work-items/RE-015-node115-stream-f-logic-wave2-byte-matches/harness
runw2() {
  local v=$1
  rm -rf $W/w2; mkdir -p $W; cp -r $H2 $W/w2
  python3 $P/w2outer/apply.py $W/w2 $P/w2outer/$v.rs
  echo "\$ build wave-2 harness + w2outer/$v.rs (rustc $(rustc +1.95.0 --version | cut -d" " -f2), default codegen units)"
  (cd $W/w2 && CARGO_TARGET_DIR=$PWD/../w2target cargo +1.95.0 build --release --offline --locked 2>&1 | grep -E "^error" -A5 | head -10)
  local B=$W/w2target/release/mybin S
  S=$(nm $B | grep -F 6ob_str28_ | grep -v drop_in | head -1 | cut -d" " -f3)
  echo "\$ python3 $P/cmp.py 0x2968810 0x2968b3a mybin <ob_str closure>"
  python3 -u $P/cmp.py 0x2968810 0x2968b3a $B "$S" > $W/w2diff.txt
  head -1 $W/w2diff.txt
  echo "differing diff lines: $(grep -c "^[<>]" $W/w2diff.txt)"
  tail -n +2 $W/w2diff.txt
  S=$(nm $B | grep -F 9wa_str_ro28_ | grep -v drop_in | head -1 | cut -d" " -f3)
  echo "\$ python3 $P/cmp.py 0x297e360 0x297e5ce mybin <wa_str_ro closure>   (inner, already registered window)"
  python3 -u $P/cmp.py 0x297e360 0x297e5ce $B "$S" > $W/w2diff.txt
  head -1 $W/w2diff.txt
  echo "differing diff lines: $(grep -c "^[<>]" $W/w2diff.txt)"
}
runw2 outer_o16
runw2 outer_o17
runw2 outer_o5c
runw2 outer_o7c
runw2 outer_o2r
runw2 outer_o1r
runw2s() {
  local v=$1
  rm -rf $W/w2; mkdir -p $W; cp -r $H2 $W/w2
  python3 $P/w2outer/apply.py $W/w2 $P/w2outer/$v.rs
  echo "\$ build wave-2 harness + w2outer/$v.rs (rustc $(rustc +1.95.0 --version | cut -d" " -f2), default codegen units)"
  (cd $W/w2 && CARGO_TARGET_DIR=$PWD/../w2target cargo +1.95.0 build --release --offline --locked 2>&1 | grep -E "^error" -A5 | head -10)
  local B=$W/w2target/release/mybin S
  S=$(nm $B | grep -F 6ob_s3228_ | grep -v drop_in | head -1 | cut -d" " -f3)
  echo "\$ python3 $P/cmp.py 0x2968470 0x2968801 mybin <ob_s32 closure>   (FDE extent of 0x2968470)"
  python3 -u $P/cmp.py 0x2968470 0x2968801 $B "$S" > $W/w2diff.txt
  head -1 $W/w2diff.txt
  echo "differing diff lines: $(grep -c "^[<>]" $W/w2diff.txt)"
  tail -n +2 $W/w2diff.txt
  S=$(nm $B | grep -F 9wa_s32_ro28_ | grep -v drop_in | head -1 | cut -d" " -f3)
  echo "\$ python3 $P/cmp.py 0x29832c0 0x298356a mybin <wa_s32_ro closure>   (inner, already registered window)"
  python3 -u $P/cmp.py 0x29832c0 0x298356a $B "$S" > $W/w2diff.txt
  head -1 $W/w2diff.txt
  echo "differing diff lines: $(grep -c "^[<>]" $W/w2diff.txt)"
}
runw2s outer_s32k
B=$W/w2target/release/mybin
S=$(nm $B | grep -F 6ob_str28_ | grep -v drop_in | head -1 | cut -d" " -f3)
for r in "0x2968b40 0x2968e6a" "0x2968e70 0x296919a"; do
  echo "\$ python3 $P/cmp.py $r mybin <ob_str closure from the outer_s32k build>   (sibling outer, other inner vtable)"
  python3 -u $P/cmp.py $r $B "$S" > $W/w2diff.txt
  head -1 $W/w2diff.txt
  echo "differing diff lines: $(grep -c "^[<>]" $W/w2diff.txt)"
done
echo "== outer_m3: aggregate (memory-ABI) ctx in the outer and wa fns, converted to ReqCtxPP only for the inner fn; __self bound first =="
runw2 outer_m3
runw2s outer_m3
B=$W/w2target/release/mybin
S=$(nm $B | grep -F 6ob_str28_ | grep -v drop_in | head -1 | cut -d" " -f3)
for r in "0x2968b40 0x2968e6a" "0x2968e70 0x296919a"; do
  echo "\$ python3 $P/cmp.py $r mybin <ob_str closure from the outer_m3 build>   (sibling outer, other inner vtable)"
  python3 -u $P/cmp.py $r $B "$S" > $W/w2diff.txt
  head -1 $W/w2diff.txt
  echo "differing diff lines: $(grep -c "^[<>]" $W/w2diff.txt)"
done
