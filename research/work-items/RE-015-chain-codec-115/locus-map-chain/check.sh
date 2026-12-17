set -eu
q=$(dirname "$0")
mkdir -p work
bash "$q/../locus-map-next/check.sh" >work/map-chain-base.log 2>&1 || { tail -30 work/map-chain-base.log; exit 1; }
grep -E '^(matched|visitor replay|test result|rustc |[a-f0-9]{64}  (src|work/locus-))' work/map-chain-base.log
bash "$q/../json-unicode-escapes/check.sh" >work/chain-unicode.log 2>&1
grep "^matched " work/chain-unicode.log
for i in 1 2; do
    rustc --edition=2021 -O "$q/probe.rs" --extern chain=work/libchain.rlib -o work/map-chain
    sha256sum work/map-chain > "work/map-chain-$i.sha"
done
cmp work/map-chain-1.sha work/map-chain-2.sha
cat work/map-chain-1.sha
python3 -B "$q/compare.py"
cmp work/locus-results.json "$q/visitors.json"
