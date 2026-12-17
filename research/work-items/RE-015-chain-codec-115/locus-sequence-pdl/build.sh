set -eu
q=$(dirname "$0")
c=src/node115-chain-name-codec
mkdir -p work
rustc -Vv
objdump --version | head -1
sha256sum "$c"/{src,tests}/locus.rs "$c/Cargo.lock" "$q/body.rs"
rustc --edition=2021 -O --crate-name chain --crate-type rlib "$c/src/lib.rs" -o work/libseq.rlib
for n in 1 2; do
 rustc --edition=2021 -O --crate-type lib --emit=obj -C relocation-model=static --extern chain=work/libseq.rlib "$q/body.rs" -o work/seq-$n.o
done
cmp work/seq-1.o work/seq-2.o
sha256sum work/seq-?.o
objdump -dr -Mintel work/seq-1.o
ld -v
rustc --edition=2021 -O --extern chain=work/libseq.rlib "$q/probe.rs" -o work/pdl
python3 -B "$q/compare.py"
