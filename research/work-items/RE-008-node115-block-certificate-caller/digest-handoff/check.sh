set -eu
d=$(dirname "$0")
c=src/node115-certificate-caller
mkdir -p work
go version
rustc -Vv
readelf --version | head -1
bash "$d/oracle.sh" >work/i3926-expected
cat work/i3926-expected
python3 -B "$d/trace_join.py"
export CARGO_TARGET_DIR="$PWD/work/i3926-build"
for flag in '' '--release'; do
    cargo test --offline --locked --quiet $flag --manifest-path "$c/Cargo.toml"
done
sha256sum artifacts/node/115/hl-node
