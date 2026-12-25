set -eu
src=src/node115-stake-count-gate/member_map.rs
root=work/member_joint
rustc -Vv
python3 -c 'import sys,elftools; print(sys.version,elftools.__version__)'
sha256sum "$src"
for i in a b; do
    mkdir -p "$root/$i"
    rustc --crate-name probe -Cllvm-args=-rotation-max-header-size=3 \
        -Cllvm-args=-inline-threshold=30 -O -Clto=thin -Ccodegen-units=1 \
        -Coverflow-checks=yes -Csave-temps "$src" -o "$root/$i/probe"
done
python3 "$(dirname "$0")/check.py"
for opt in 0 3; do
    rustc --test -Copt-level=$opt -Coverflow-checks=yes "$src" -o "$root/test"
    "$root/test"
done
