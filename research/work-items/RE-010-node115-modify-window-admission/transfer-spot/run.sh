set -eu
p=research/work-items/RE-010-node115-modify-window-admission/transfer-spot
s=src/node115-modify-window-admission
w=work/spot3919
rustc -V
mkdir -p "$w"
python3 -V
for n in a b; do
    rustc --edition=2021 --crate-type=lib --emit=obj -O "$s/spot.rs" -o "$w/$n.o"
    cargo build --quiet --release --locked --offline --manifest-path "$s/Cargo.toml" --target-dir "$w/$n"
    rustc --edition=2021 -O "$p/probe.rs" --extern node115_modify_window_admission="$w/$n/release/libnode115_modify_window_admission.rlib" -o "$w/$n/probe"
done
cmp "$w/a.o" "$w/b.o"
cmp "$w/a/probe" "$w/b/probe"
cp "$w/a/probe" "$w/probe"
python3 "$p/replay.py"
