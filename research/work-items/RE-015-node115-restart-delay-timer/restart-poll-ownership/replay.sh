set -eu
p=$(dirname "$0")
s=src/node115-restart-delay
rustc -V
cargo -V
python3 -V
readelf -Wl artifacts/node/115/hl-node | grep LOAD
uname -sm
objdump --version | head -1
python3 "$p/check.py"
for pair in '2af0157 2af01d8' '2af022d 2af024f' '2af04dc 2af04ef' '2a90a50 2a90abf' '2a90c45 2a90d47' '2a90db6 2a90dff' '2abccf0 2abcd6e'; do
    set -- $pair
    objdump -w -Mintel -d --start-address=0x"$1" --stop-address=0x"$2" artifacts/node/115/hl-node
done
sha256sum "$s"/{Cargo.lock,src/lib.rs,tests/poll.rs}
for profile in dev release; do
    echo "$profile"
    cargo test --offline --locked --manifest-path "$s/Cargo.toml" --profile "$profile" -q
done
