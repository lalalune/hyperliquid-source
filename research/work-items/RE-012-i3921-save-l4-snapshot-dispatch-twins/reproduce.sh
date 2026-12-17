#!/usr/bin/env bash
# Rebuild the save_l4 reproducer and compare it with #115 0x273bb10; also re-derive the twin diff.
# Run from the repository root. Needs rustc 1.95.0 (rustup toolchain 1.95.0), objdump, artifacts/node/115/hl-node.
set -u
P=research/work-items/RE-012-i3921-save-l4-snapshot-dispatch-twins
H=research/work-items/RE-015-node115-stream-f-logic-wave3-byte-matches/harness
W=work/ia-save-l4-repro
rm -rf $W; mkdir -p $W; cp -r $H $W/h
cp $P/reproducer_main.rs $W/h/mybin/src/main.rs
echo "\$ build reproducer_main.rs (rustc $(rustc +1.95.0 --version | cut -d" " -f2), codegen-units=256)"
(cd $W/h && CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256 CARGO_TARGET_DIR=$PWD/../target cargo +1.95.0 build --release --locked 2>&1 | grep -E "^error" -A5 | head -10)
echo "\$ python3 $P/cmp.py 0x273bb10 0x273bd19 mybin save_l4"
python3 -u $P/cmp.py 0x273bb10 0x273bd19 $W/target/release/mybin save_l4 > $W/out.txt
head -1 $W/out.txt
echo "differing diff lines: $(grep -c "^[<>]" $W/out.txt)"
tail -n +2 $W/out.txt > $W/comparison.diff
cmp -s $W/comparison.diff $P/comparison.diff && echo "comparison.diff: identical to committed" || echo "comparison.diff: DIFFERS from committed"
echo "\$ normalized twin diff 0x273bd20..0x273bf29 vs 0x273bb10..0x273bd19"
python3 -c "import sys,difflib; sys.path.insert(0,sys.argv[1]); import cmp as c; a=c.dis(c.NODE,sys.argv[2],sys.argv[3]); b=c.dis(c.NODE,sys.argv[4],sys.argv[5]); print(len(a),len(b)); [print(l) for l in difflib.unified_diff(b,a,lineterm='',n=0)]" $P 0x273bd20 0x273bf29 0x273bb10 0x273bd19
