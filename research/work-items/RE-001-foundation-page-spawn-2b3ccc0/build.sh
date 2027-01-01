set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || { [ "$#" -eq 2 ] && [ "$2" != --short ]; }; then
    echo "usage: $0 <arg1> [--short]" >&2
    exit 2
fi
root=$1
here=$(cd "$(dirname "$0")" && pwd)
p=research/work-items/RE-001-foundation-discard-2b2b3f0
dir=$root/pages
if [ "${2:-}" = --short ]; then dir=$root/short; fi
mkdir -p "$dir"
cat "$p/worker.rs" "$here/page.rs" >"$dir/worker.rs"
if [ "${2:-}" = --short ]; then
    sed -i 's/K67,//;s/K67$//' "$dir/worker.rs"
fi
sed -e "s@^src=.*@src=$dir/worker.rs@" -e "s@dir=\$root/discard\$@dir=$dir@" -e "s/codegen-units=1/codegen-units=4/" \
    -e '/^    keep(discard_wait());/a\    black_box(keep_page as fn(worker::Capture));\n}\nfn keep_page(arg: worker::Capture) { keep(launch(arg));\n}\nasync fn launch(arg: worker::Capture) -> anyhow::Result<()> {\n    let _ = black_box(tokio::task::spawn_blocking(worker::page(arg)).await?); Ok(())' "$p/build.sh" >"$dir/build.sh"
bash "$dir/build.sh" "$root" >"$dir/log"
if [ "${2:-}" != --short ]; then
    for threshold in 180 160; do
        out="$root/shutdown-$threshold"
        mkdir -p "$out"
        sed -e "s@$dir@$out@g" -e 's/codegen-units=4/codegen-units=1/' \
            -e "s/inline-threshold=240/inline-threshold=$threshold/" "$dir/build.sh" >"$out/build.sh"
        cp "$dir/worker.rs" "$out/worker.rs"
        bash "$out/build.sh" "$root" >"$out/log"
    done
fi
