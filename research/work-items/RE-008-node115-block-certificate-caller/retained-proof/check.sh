set -eu
d=$(dirname "$0")
c=src/node115-certificate-caller
mkdir -p work
go version
readelf --version | head -1
cargo -V
rustc -Vv
sha256sum "$c"/Cargo.lock "$c"/src/{lib,retained,replay}.rs "$c"/tests/{proof.rs,attachments.txt}
python3 -B "$d/flow.py"
bash "$d/../digest-handoff/oracle.sh" >work/i3926-prefixed
GO111MODULE=off GOPROXY=off GOPATH="$PWD/work/i3926-oracle" go run "$d/vectors.go" >work/i3926-attachments
cmp "$c/tests/attachments.txt" work/i3926-attachments
cat work/i3926-attachments
export CARGO_TARGET_DIR="$PWD/work/i3926-build"
for mode in '' --release; do
    cargo test --locked --offline --quiet $mode --manifest-path "$c/Cargo.toml"
done
sha256sum artifacts/node/115/hl-node
