set -eu
p=research/work-items/RE-010-node115-modify-window-admission/transfer-legs
c=src/node115-modify-window-admission
w=work/legs3919
mkdir -p "$w"
rustc -V
python3 -V
ld -v
cargo build --quiet --release --locked --offline --manifest-path "$c/Cargo.toml" --target-dir "$w"
rustc --edition=2021 -O "$p/probe.rs" --extern node115_modify_window_admission="$w/release/libnode115_modify_window_admission.rlib" -o "$w/probe"
for n in a b; do
    rustc --edition=2021 --emit=obj -O -C relocation-model=static "$p/restore.rs" -o "$w/$n.o"
done
cmp "$w/a.o" "$w/b.o"
readelf -Wr "$w/a.o"
python3 "$p/replay.py"
