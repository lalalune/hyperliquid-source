P=research/work-items/RE-002-i3929-p01-crit-ignore-rmp
run() { echo "\$ $*"; eval "$@" 2>&1 | sed "s|$TMPDIR|\$TMPDIR|g; s|$HOME|~|g"; echo; }
run rustc +1.95.0 -V
run sha256sum artifacts/node/115/hl-node
run "bash $P/build.sh \$TMPDIR/cr-main 2>&1 | tail -1"
run "(cd $P && python3 match.py --generate \$TMPDIR/cr-main/t/x86_64-unknown-linux-gnu/release/deps --packet . | tail -5)"
run "(cd $P && python3 match.py --packet . | tail -1)"
echo "\$ : negative control, the RE-008 misc harness unchanged, without the two newtypes"
run "rm -rf \$TMPDIR/cr-neg; mkdir -p \$TMPDIR/cr-neg; cp $P/packet.json \$TMPDIR/cr-neg/; bash $P/build.sh \$TMPDIR/cr-plain plain 2>&1 | tail -1"
run "python3 $P/match.py --generate \$TMPDIR/cr-plain/t/x86_64-unknown-linux-gnu/release/deps --packet \$TMPDIR/cr-neg | tail -1"
run "rm -rf \$TMPDIR/cr-main \$TMPDIR/cr-plain \$TMPDIR/cr-neg"
