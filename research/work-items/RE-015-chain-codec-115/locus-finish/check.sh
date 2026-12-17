set -eu
p=$(dirname "$0")
mkdir -p work
bash "$p/../locus-sequence-chain/check.sh" >work/finish-seq.log 2>&1 || { tail -30 work/finish-seq.log; exit 1; }
head -12 work/finish-seq.log
grep -E '^(matched|visitor replay|rejected|[a-f0-9]+  work/locus-)' work/finish-seq.log
for i in 1 2; do
    rustc --edition=2021 -O "$p/probe.rs" --extern chain=work/libchain.rlib -o work/finish
    sha256sum work/finish > "work/finish-$i.sha"
done
cmp work/finish-1.sha work/finish-2.sha
cat work/finish-1.sha
python3 -B "$p/compare.py"
