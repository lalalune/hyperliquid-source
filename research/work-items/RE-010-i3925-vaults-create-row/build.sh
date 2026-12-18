set -eu
p=$(dirname "$0")
h=work/v75/source/harness
mkdir -p "$h/src"
cp "$p"/Cargo.{toml,lock} "$h/"
cp "$p"/{main,lib,sub_account}.rs "$h/src/"
cp research/work-items/RE-010-i3925-vaults-address-abi/harness/src/{err,map,hash}.rs "$h/src/"
sed -i 's/SubAccountExists = 231/SubAccountExists(User) = 231/' "$h/src/err.rs"
cp -R research/work-items/RE-001-i3925-vaults-subaccount-modify-cleanup/harness/base "$h/"
for out in "$@"; do
    CARGO_INCREMENTAL=0 RUSTFLAGS='-C save-temps' cargo +1.95.0 build \
      -j 5 --release --offline --locked --target x86_64-unknown-linux-gnu \
      --target-dir "$out" --manifest-path "$h/Cargo.toml"
done
