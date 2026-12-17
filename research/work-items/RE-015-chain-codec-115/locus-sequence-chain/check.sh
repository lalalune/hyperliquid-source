set -eu
p=$(dirname "$0")
mkdir -p work
bash "$p/../locus-map-completion/check.sh" >work/seq-map.log 2>&1 || { tail -30 work/seq-map.log; exit 1; }
head -12 work/seq-map.log
grep -E '^(matched|visitor replay|rejected|[a-f0-9]+  work/locus-)' work/seq-map.log
for i in 1 2; do
    rustc --edition=2021 -O "$p/probe.rs" --extern chain=work/libchain.rlib -o work/seq-chain
    sha256sum work/seq-chain > "work/seq-$i.sha"
done
cmp work/seq-1.sha work/seq-2.sha
cat work/seq-1.sha
python3 -B "$p/compare.py"
