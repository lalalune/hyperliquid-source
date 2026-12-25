set -eu
p=research/work-items/RE-010-node115-modify-window-admission/transfer-prefix
c=src/node115-modify-window-admission
w=work/transfer3919
mkdir -p "$w"
rustc -V
python3 -V
cargo build --quiet --release --locked --offline --manifest-path "$c/Cargo.toml" --target-dir "$w"
rustc --edition=2021 -O "$p/probe.rs" --extern node115_modify_window_admission="$w/release/libnode115_modify_window_admission.rlib" -o "$w/probe"
python3 "$p/replay.py"
