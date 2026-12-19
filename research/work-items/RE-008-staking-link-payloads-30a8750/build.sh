set -eu
root=$(realpath -m "$1")
mkdir -p "$root"
test ! -e "$root/src"
cp -R research/work-items/RE-008-alt-epoch-records/harness "$root/src"
new="$root/src/l/src/small.rs"
if [[ ${2:-} != control ]]; then
sed -i 's/, Linked { staking_user: User }, Staker { trading_user: User }, None }/, TradingUser { staking_user: User }, StakingUser { trading_user: User } }/' "$new"
fi
p="$root/src"
export CARGO_TARGET_DIR="$(realpath -m "$1")"
cd "$p"
vendor=/home/ubuntu/hl/code_Mainnet/z_vendor
rmp=$(cargo +1.95.0 metadata --offline --locked --format-version 1 | python3 -c 'import json,sys,pathlib; p,=[x for x in json.load(sys.stdin)["packages"] if x["name"]=="rmp-serde" and x["version"]=="1.3.0"];print(pathlib.Path(p["manifest_path"]).parent)')
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix=$rmp=$vendor/rmp-serde"
cargo +1.95.0 build --release --offline --locked -j2
