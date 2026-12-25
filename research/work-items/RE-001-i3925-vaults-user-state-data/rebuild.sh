# rebuild.sh DIR: compile probe.rs and bin.rs into the empty directory DIR and compare. Nothing is linked or run.
set -eu
p=$(cd "$(dirname "$0")" && pwd)
t=${1:?empty directory}
f="+1.95.0 --edition 2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes"
rustc +1.95.0 -V
rustc $f -Clinker-plugin-lto --crate-type rlib --crate-name probe --out-dir "$t" "$p/probe.rs"
rustc $f -Clto=thin -Csave-temps "-Clinker=$(command -v true)" --crate-name probe_bin -o "$t/probe_bin" "$p/bin.rs" --extern "probe=$t/libprobe.rlib"
python3 -B "$p/data.py" --objects "$t" ${2:-}
