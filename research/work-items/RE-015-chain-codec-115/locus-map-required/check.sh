set -eu
q=$(dirname "$0")
s=src/node115-chain-name-codec
sha256sum "$s"/{src,tests}/locus.rs "$s/Cargo.lock"
bash "$q/../locus-map-chain/check.sh" >work/required-base.log 2>&1 || { tail -25 work/required-base.log; exit 1; }
grep -E '^(matched|visitor replay|test result|rustc |[a-f0-9]{64}  (src|work/locus-))' work/required-base.log
for i in 1 2; do
    rustc --edition=2021 -O "$q/probe.rs" --extern chain=work/libchain.rlib -o work/required
    sha256sum work/required > "work/required-$i.sha"
done
cmp work/required-1.sha work/required-2.sha
cat work/required-1.sha
python3 -B "$q/compare.py"
