set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || { [ "$#" -eq 2 ] && [ "$2" != --implicit ]; }; then
    echo "usage: $0 <arg1> [--implicit]" >&2
    exit 2
fi
root=$1
here=$(cd "$(dirname "$0")" && pwd)
src=$here/worker.rs
dir=$root/markers
if [ "${2:-}" = --implicit ]; then
    dir=$root/markers-implicit
    mkdir -p "$dir"
    sed -e 's/std::mem::ManuallyDrop<String>/String/' -e '/^impl Drop for Request {/,/^}/d' "$src" >"$dir/worker.rs"
    src=$dir/worker.rs
fi
d=$root/tokio/release/deps
j=$root/alloc/release/deps
a=$root/anylib/release/deps
export REPLAY_ROOT="$PWD"
mkdir -p "$dir"
flags=(-L "dependency=$a" --extern "anyhow=$(echo "$a"/libanyhow-*.rlib)" --edition=2024 -C opt-level=3 -C codegen-units=1 -C overflow-checks=yes -C save-temps --out-dir "$dir" -L "dependency=$d" -L "dependency=$j")
python3 - "$dir" "$root/result1/replay.rs" <<'PY'
import sys,pathlib
d=pathlib.Path(sys.argv[1])
s=pathlib.Path(sys.argv[2]).read_text()
s=s[:s.index('#[derive(Clone)]')]+'use worker::Request;\n'+s[s.index('#[inline(never)]\nfn finish'):]
s=s.replace('move || worker(item)', 'worker::make(item)')
i=s.index('    let req = Request {')
j=s.index('    keep(wait(req));', i)
s=s[:i]+'    let req = Request::default();\n'+s[j:]
s=s.replace('    keep(wait(req));','''    keep(wait(req));
    keep(discard_wait());
}
async fn discard_wait() -> anyhow::Result<()> {
    tokio::task::spawn_blocking(worker::discard(Request::default())).await??;
    Ok(())''')
(d/'replay.rs').write_text(s)
PY
rustc +1.95.0 --crate-name worker --crate-type rlib "${flags[@]}" -C embed-bitcode=yes "$src"
rustc +1.95.0 --crate-name blocking --crate-type rlib "${flags[@]}" -C embed-bitcode=yes --extern worker="$dir/libworker.rlib" --extern "tokio=$(echo "$d"/libtokio-*.rlib)" "$dir/replay.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -L "dependency=$dir" -C lto=thin --extern "tikv_jemallocator=$(echo "$j"/libtikv_jemallocator-*.rlib)" --extern "blocking=$dir/libblocking.rlib" research/work-items/RE-001-node115-foundation-blocking-handoff/driver.rs
nm -S "$dir"/driver.blocking.*rcgu.o.rcgu.o | grep -E 'task3raw4poll|8complete'
