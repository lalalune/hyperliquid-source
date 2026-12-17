set -eu
q=$(dirname "$0")
mkdir -p work
c=src/node115-chain-name-codec
sha256sum "$c/src/locus.rs" "$c/tests/locus.rs"
bash "$q/../json-chn-field/check.sh" >work/map-reader.log 2>&1 || { tail -30 work/map-reader.log; exit 1; }
head -4 work/map-reader.log
grep -E '^(test result|matched|rejected)' work/map-reader.log
objdump --version | head -1
for pass in 1 2; do
    rustc --edition=2021 --crate-type lib --crate-name node115_chain_name_codec -O --emit=obj "$c/src/lib.rs" -o "work/locus-$pass.o"
done
cmp work/locus-1.o work/locus-2.o
sha256sum work/locus-*.o
rustc --edition=2021 -O "$q/../locus-field-visitor/probe.rs" --extern chain=work/libchain.rlib -o work/locus-probe
python3 -B "$q/../locus-field-visitor/compare.py" >work/map-visitor.log
grep -E '^(rejected|labels)' work/map-visitor.log
rustc --edition=2021 -O "$q/probe.rs" --extern chain=work/libchain.rlib -o work/map-prefix
python3 -B "$q/compare.py"
