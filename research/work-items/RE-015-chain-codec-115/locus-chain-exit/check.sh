set -eu
p=$(dirname "$0")
mkdir -p work
bash "$p/../locus-finish/check.sh" >work/exit-finish.log 2>&1 || { tail -30 work/exit-finish.log; exit 1; }
head -12 work/exit-finish.log
grep -E '^(matched|visitor replay|rejected|[a-f0-9]+  work/locus-)' work/exit-finish.log
for i in 1 2; do
    rustc --edition=2021 -O "$p/probe.rs" --extern chain=work/libchain.rlib -o work/exit-chain
    sha256sum work/exit-chain > "work/exit-chain-$i.sha"
done
cmp work/exit-chain-1.sha work/exit-chain-2.sha
cat work/exit-chain-1.sha
python3 -B "$p/compare.py"
