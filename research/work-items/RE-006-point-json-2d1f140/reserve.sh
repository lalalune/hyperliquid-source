set -eu
p=research/work-items/RE-006-point-json-2d1f140
mkdir -p work/i83
sed 's/point-\$1/point-reserve-\$1/;s/-Cmetadata=orderbook/-Cmetadata=orderbook -Ccodegen-units=12/' "$p/build.sh" >work/i83/resbuild
for s in a b; do bash work/i83/resbuild "$s"; done
python3 -B "$p/reserve.py" "$p" >work/i83/rsvlog
cmp work/i83/rsvlog "$p/reserve.log"
