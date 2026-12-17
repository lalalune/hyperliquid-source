set -eu
q=$(dirname "$0")
c=src/node115-chain-name-codec
mkdir -p work
rustc -Vv
ld -v
objdump --version | head -1
sha256sum "$c"/{src,tests}/locus.rs "$c/Cargo.lock" "$q"/*.rs
rustc --edition=2021 -O --crate-name chain --crate-type rlib "$c/src/lib.rs" -o work/libslots.rlib
for src in body msc; do
 for n in 1 2; do
  rustc --edition=2021 -O --crate-type lib --emit=obj -C relocation-model=static --extern chain=work/libslots.rlib "$q/$src.rs" -o "work/$src-$n.o"
 done
 cmp work/$src-1.o work/$src-2.o
 sha256sum work/$src-?.o
 objdump -dr -Mintel work/$src-1.o
done
rustc --edition=2021 -O --extern chain=work/libslots.rlib "$q/probe.rs" -o work/slots
python3 -B "$q/compare.py"
