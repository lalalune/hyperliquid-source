set -eu
q=$(dirname "$0")
c=src/node115-chain-name-codec
mkdir -p work
bash "$q/../json-chn-field/check.sh" >work/locus-map.log 2>&1
head -4 work/locus-map.log
grep -E '^(test result|matched|rejected)' work/locus-map.log
objdump --version | head -1
for pass in 1 2; do
    rustc --edition=2021 --crate-type lib --crate-name node115_chain_name_codec -O --emit=obj "$c/src/lib.rs" -o "work/locus-$pass.o"
done
cmp work/locus-1.o work/locus-2.o
sha256sum work/locus-*.o
rustc --edition=2021 -O "$q/probe.rs" --extern chain=work/libchain.rlib -o work/locus-probe
python3 -B "$q/compare.py"
cmp work/locus-results.json "$q/results.json"
