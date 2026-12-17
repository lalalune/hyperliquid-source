set -eu
q=$(dirname "$0")
c=src/node115-certificate-caller
mkdir -p work
sha256sum "$c"/src/{owners,lib}.rs "$c/tests/attachment_release.rs" "$q"/{bytes,differential}.rs
bash "$q/../attachment-release/check.sh" >work/i3926-outer
grep -E '^(rustc |host:|LLVM|GNU|FDE|placed|test result)|hl-node$|Cargo.lock' work/i3926-outer
for i in 1 2; do
    rustc --edition 2021 -O --crate-type lib --emit obj "$q/bytes.rs" -o "work/i3926-bytes$i.o"
done
cmp work/i3926-bytes{1,2}.o
python3 -B "$q/inner.py"
rustc --edition 2021 -O "$q/differential.rs" -C link-arg=work/i3926-release1.o -C link-arg=work/i3926-bytes1.o -o work/i3926-diff
work/i3926-diff
sha256sum artifacts/node/115/hl-node
