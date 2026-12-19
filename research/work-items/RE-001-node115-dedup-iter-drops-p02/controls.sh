set -e
P=research/work-items/RE-001-node115-dedup-iter-drops-p02
C=$1/ctl
rm -rf $C && mkdir -p $C && cp -r $P/harness $C/
sed -i "s#../../../RE-001-node115-alt-l1map-rows#$PWD/research/work-items/RE-001-node115-alt-l1map-rows#" $C/harness/src/lib.rs
cp $C/harness/src/lib.rs $C/lib.rs
echo "== control A: drop_in_place::<(String, ..)> not address-taken"
grep -v "black_box(core::ptr::drop_in_place::<(String, Pair" $C/lib.rs > $C/harness/src/lib.rs
DEDUP_HARNESS=$C/harness DEDUP_OUT=$1/ctlA python3 $P/match.py --build --match 2>&1 | grep -E "windows|\"bytes\"|refused_bytes"
echo "== control B: u64 map key in the 244-byte type (ring stride also 0x60, tree node 1168 B instead of 1120 B)"
sed "s/IntoIter<(Bytes<20>, Pair<L1Map<u32,/IntoIter<(Bytes<20>, Pair<L1Map<u64,/" $C/lib.rs > $C/harness/src/lib.rs
cmp -s $C/lib.rs $C/harness/src/lib.rs && exit 1
DEDUP_HARNESS=$C/harness DEDUP_OUT=$1/ctlB python3 $P/match.py --build --match 2>&1 | grep -E "windows|\"bytes\"|refused_bytes"
echo "== control C: no second consumer of BTreeMap<u32, Words<11>> (collect_words11 removed)"
python3 -c "import re,sys; s=open(sys.argv[1]).read(); t=re.sub(r\"///[^\\n]*\\n.\\[inline\\(never\\)\\]\\npub fn collect_words11[^}]*}\\n\", \"\", s); assert t != s; open(sys.argv[2], \"w\").write(t)" $C/lib.rs $C/harness/src/lib.rs
DEDUP_HARNESS=$C/harness DEDUP_OUT=$1/ctlC python3 $P/match.py --build --match 2>&1 | grep -E "windows|\"bytes\"|refused_bytes"
