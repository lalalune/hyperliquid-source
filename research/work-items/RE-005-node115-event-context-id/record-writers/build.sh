set -eu
out=work/i3914/"${1:?fresh directory name}"
mkdir -p work/i3914
mkdir "$out"
cp -r research/work-items/RE-010-i3917-block-event-drain/harness "$out/"
sed -i '/^pub fn sends() {/a\    b(base::records::put::<MiscEvent> as *const ());\n    b(base::records::put::<Group<[MiscEvent; 1]>> as *const ());' "$out/harness/l/src/recorders.rs"
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$(realpath "$out")"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
cd "$out/harness"
cargo +1.95.0 build --release --offline --locked -p block_events_bin
