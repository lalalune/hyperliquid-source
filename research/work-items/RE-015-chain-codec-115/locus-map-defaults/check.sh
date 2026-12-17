set -eu
q=$(dirname "$0")
mkdir -p work
bash "$q/../locus-map-required/check.sh" >work/defaults-base.log 2>&1 || { tail -30 work/defaults-base.log; exit 1; }
grep -E '^(matched|visitor replay|test result|rustc |[a-f0-9]{64}  (src|work/locus-))' work/defaults-base.log
for i in 1 2; do
    rustc --edition=2021 -O "$q/probe.rs" --extern chain=work/libchain.rlib -o work/defaults
    sha256sum work/defaults > "work/defaults-$i.sha"
done
cmp work/defaults-1.sha work/defaults-2.sha
cat work/defaults-1.sha
python3 -B "$q/compare.py"
