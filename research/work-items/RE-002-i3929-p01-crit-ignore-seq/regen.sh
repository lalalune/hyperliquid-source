P=research/work-items/RE-002-i3929-p01-crit-ignore-seq
run() { echo "\$ $*"; eval "$@" 2>&1 | sed "s|$TMPDIR|\$TMPDIR|g; s|$HOME|~|g"; echo; }
run rustc +1.95.0 -V
run sha256sum artifacts/node/115/hl-node
run "rm -rf \$TMPDIR/ci-main; bash $P/build.sh \$TMPDIR/ci-main 2>&1 | tail -1"
run "(cd $P && python3 match.py --generate \$TMPDIR/ci-main/out/release/deps --packet . | tail -4)"
run "(cd $P && python3 match.py --packet . | tail -1)"
echo "\$ : negative control, Vec<Ignore> decoded directly instead of the CritMsgIgnores newtype"
run "rm -rf \$TMPDIR/ci-vec \$TMPDIR/ci-neg; mkdir -p \$TMPDIR/ci-neg; cp $P/packet.json \$TMPDIR/ci-neg/; bash $P/build.sh \$TMPDIR/ci-vec vec 2>&1 | tail -1"
run "python3 $P/match.py --generate \$TMPDIR/ci-vec/out/release/deps --packet \$TMPDIR/ci-neg | tail -4"
run "rm -rf \$TMPDIR/ci-main \$TMPDIR/ci-vec \$TMPDIR/ci-neg"
