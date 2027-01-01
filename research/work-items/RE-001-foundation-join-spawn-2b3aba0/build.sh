set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || { [ "$#" -eq 2 ] && [ "$2" != --plain ]; }; then
    echo "usage: $0 <arg1> [--plain]" >&2
    exit 2
fi
root=$1
here=$(cd "$(dirname "$0")" && pwd)
p=research/work-items/RE-001-foundation-discard-2b2b3f0
dir=$root/fields
if [ "${2:-}" = --plain ]; then dir=$root/simple; fi
mkdir -p "$dir"
cat "$p/worker.rs" "$here/large.rs" >"$dir/worker.rs"
if [ "${2:-}" = --plain ]; then
    sed -i "/pub opaque:/,/pub other:/c\    pub opaque: [u64; 99]," "$dir/worker.rs"
fi
sed -e "s@^src=.*@src=$dir/worker.rs@" -e "s@dir=\$root/discard\$@dir=$dir@" -e "s/codegen-units=1/codegen-units=4/" \
    -e '/^    keep(discard_wait());/a\    black_box(keep_wide as fn(worker::Capture));\n}\nfn keep_wide(arg: worker::Capture) { keep(launch(arg));\n}\nasync fn launch(arg: worker::Capture) -> anyhow::Result<()> {\n    drop(tokio::task::spawn_blocking(worker::wide(arg)).await?); Ok(())' "$p/build.sh" >"$dir/build.sh"
bash "$dir/build.sh" "$root" >"$dir/log"
