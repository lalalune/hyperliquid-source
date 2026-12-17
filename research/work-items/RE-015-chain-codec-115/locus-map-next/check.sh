set -eu
q=$(dirname "$0")
mkdir -p work
bash "$q/../locus-chain-exit/check.sh" >work/map-next-base.log 2>&1 || { tail -30 work/map-next-base.log; exit 1; }
grep -E '^(matched|visitor replay|test result|rustc |[a-f0-9]{64}  (src|work/locus-))' work/map-next-base.log
for i in 1 2; do
    rustc --edition=2021 -O "$q/probe.rs" --extern chain=work/libchain.rlib -o work/map-next
    sha256sum work/map-next > "work/map-next-$i.sha"
done
cmp work/map-next-1.sha work/map-next-2.sha
cat work/map-next-1.sha
python3 -B "$q/compare.py"
