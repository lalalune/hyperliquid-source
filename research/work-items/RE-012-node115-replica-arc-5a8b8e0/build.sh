set -eu
# Reuse the replica model. Change its Arc payload and the number of codegen units.
d=research/work-items/RE-012-node115-replica-counter-5648a30
out=$1
units=${5:-2}
tmp=$(mktemp -d work/owner.XXXXXXXX)
sed 's/Arc<u64>/Arc<Live>/;s/Arc::new(0)/Arc::new(Live::Other)/' "$d/greeting.rs" >"$tmp/greeting.rs"
sed "s/codegen-units=4/codegen-units=$units/" "$d/build.sh" >"$tmp/build.sh"
bash "$tmp/build.sh" "$out" "$2" "$3" "$4"
nm -SC "$out"/driver.probe*.o | grep ' T .*Arc<.*Live.*drop_slow'
