set -u
: Negative-control sweep. Each vN.rs replaces fn scale in harness/src/main.rs, the harness is rebuilt, the builder_fee body is
: compared instruction by instruction with node 115 0x421e240..0x421e4dd and main.rs is restored at the end. v2 is the committed shape.
: Run from the repository root: bash research/work-items/RE-001-node115-foundation-p07-decimal-pct/variants/run.sh
H=research/work-items/RE-001-node115-foundation-p07-decimal-pct
W=$(mktemp -d)
S=_ZN8fd_probe4usea11builder_fee17h28c149040841fc87E
norm() { grep -P '^\s+[0-9a-f]+:' | sed -E 's/^\s+[0-9a-f]+:\s+//; s/<[^>]*>//; s/[#].*//'; }
objdump -d -M intel --no-show-raw-insn --start-address=0x421e240 --stop-address=0x421e4dd artifacts/node/115/hl-node | norm > $W/target.txt
cp $H/harness/src/main.rs $W/main.rs.orig
for v in $H/variants/v*.rs; do
  n=$(basename $v .rs)
  python3 -c 'import sys; p,v=sys.argv[1:]; s=open(p).read(); a=s.index("    fn scale("); b=s.index("    // Build devices"); open(p,"w").write(s[:a]+open(v).read()+s[b:])' $H/harness/src/main.rs $v
  bash $H/build.sh $W/b > $W/$n.log 2>&1 || { echo $n BUILDFAIL; continue; }
  for o in $W/b/objs/*.o; do objdump -d -M intel --no-show-raw-insn --disassemble=$S $o | norm > $W/$n.txt; [ -s $W/$n.txt ] && break; done
  echo $n lines $(wc -l < $W/$n.txt) diff $(diff $W/$n.txt $W/target.txt | grep -v -E '(call|j[a-z]+) ' | grep -c '^[<>]') $(grep -m1 'sub    rsp' $W/$n.txt)
done
cp $W/main.rs.orig $H/harness/src/main.rs; rm -rf $W
