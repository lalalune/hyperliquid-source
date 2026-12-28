#!/usr/bin/env bash
# RE-001 #3914. All inputs are repository Rust sources. Keep objects without linking.
set -euo pipefail
rootdir=$(realpath "$1")
packet=$(dirname "$(realpath "$0")")
cd "$packet/../../.."
mkdir -p "$rootdir"

# bridge
(
set -- lib14 14
d=$rootdir
src=research/work-items/RE-011-i3917-bridge-plain-serde-json/harness
tag=$1
cp -r "$src" "$d/$tag"
sed "s#@ROOT@#$PWD#g" "$src/Cargo.toml.in" >"$d/$tag/Cargo.toml"
cat "$packet/quorum.rs" >>"$d/$tag/src/lib.rs"
sed -i "s/codegen-units = 16/codegen-units = $2/" "$d/$tag/Cargo.toml"
sed -i '/fn main() {/a\    black_box(h::by_user as *const ()); black_box(h::by_destination as *const ()); black_box(h::by_digest as *const ()); black_box(h::no_value as *const ());' "$d/$tag/src/main.rs"
export CARGO_TARGET_DIR="$d/target" CARGO_INCREMENTAL=0 KEEP="$d/$tag.objects"
mkdir "$KEEP"
flags=("-Clinker=$PWD/research/work-items/RE-001-node115-five-record-names/keep.sh" --cap-lints allow "-Csymbol-mangling-version=v0")
for path in src/global-constants/vendor/serde_json-1.0.152 src/node-runtime/vendor/serde_core-1.0.229;do
 lib=${path##*/}
 flags+=("--remap-path-prefix=$PWD/$path=/home/ubuntu/hl/code_Mainnet/z_vendor/${lib%-*}")
done
printf -v CARGO_ENCODED_RUSTFLAGS '%s\037' "${flags[@]}"
export CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS%?}"
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path "$d/$tag/Cargo.toml" --bin h -- -Ccodegen-units=${2:-16}
)

# action
(
set -- qnew320 8 320
d=$rootdir
t=x86_64-unknown-linux-gnu
h=research/work-items/RE-002-i3929-p12-vote-action-pretty-json/harness
p=research/work-items/RE-001-node115-vote-global-json
tag=$1;out=$d/$tag
mkdir "$out" "$d/$tag.objects"
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
v="$PWD/src/node-runtime/vendor/serde_json-1.0.154"
export RUSTFLAGS="--remap-path-prefix=$v=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
cargo +1.95.0 build -j3 --release --offline --locked --target "$t" -p node115-alt-trading-action-serialize -p serde_json -p serde -p tikv-jemallocator --manifest-path "$h/Cargo.toml" --target-dir "$d/action-lib"
patch -s -o "$out/vote_action.rs" "$h/src/vote_action.rs" <"$p/vote_action.patch"
patch -s -o "$out/test.rs" "$h/src/main.rs" <"$p/main.patch"
sed -i '/fn main() {/a\    black_box(write_quorum as *const ());' "$out/test.rs"
head -3 "$packet/quorum.rs" >>"$out/test.rs"
cat >>"$out/test.rs" <<'RS'
fn write_quorum(q: &QuorumStatus<VoteGlobalAction>, s: &mut Pretty<'_>) -> serde_json::Result<()> {
    q.serialize(s)
}
RS
deps=$d/action-lib/$t/release/deps
args=(rustc +1.95.0 -Awarnings -O -Coverflow-checks=yes --edition=2021
      -L dependency="$deps" -L dependency="$d/action-lib/release/deps" --target "$t")
for name in serde serde_json tikv_jemallocator node115_alt_trading_action_serialize;do
 libs=("$deps"/lib"$name"-*.rlib)
 test "${#libs[@]}" = 1
 args+=(--extern "$name=${libs[0]}")
done
export KEEP="$d/$tag.objects"
args+=("-Clinker=$PWD/research/work-items/RE-001-node115-five-record-names/keep.sh")
cd "$out"
"${args[@]}" -Csymbol-mangling-version=v0 -Clto=thin -Ccodegen-units="${2:-8}" -Cllvm-args=-inline-threshold=${3:-320} -Cllvm-args=-inlinehint-threshold=${3:-320} test.rs
)

# library
(
set -- qr16 16 400
base=$rootdir
t=x86_64-unknown-linux-gnu
lib=$base/action-lib
deps=$lib/$t/release/deps
args=(rustc +1.95.0 -Awarnings -O -Coverflow-checks=yes --edition=2021
      -L dependency="$deps" -L dependency="$lib/release/deps" --target "$t")
for name in serde serde_json tikv_jemallocator node115_alt_trading_action_serialize;do
 libs=("$deps"/lib"$name"-*.rlib)
 test "${#libs[@]}" = 1
 args+=(--extern "$name=${libs[0]}")
done
dir=$base/$1
mkdir "$dir" "$dir.objects"
cp "$base/qnew320/vote_action.rs" "$dir"
sed 's/^fn write_quorum/pub fn write_quorum/;s/^fn main/pub fn main/;s/^mod vote_action/pub mod vote_action/' "$base/qnew320/test.rs" > "$dir/lib.rs"
cd "$dir"
"${args[@]}" -Csymbol-mangling-version=v0 --crate-type rlib -Ccodegen-units="${2:-16}" -Cllvm-args=-inlinehint-threshold="${3:-400}" lib.rs
cd "$dir.objects"
ar x "$dir/liblib.rlib"
)

# fields
(
set -- qf3 3
base=$rootdir
root=$PWD
src=research/work-items/RE-001-node115-list-writers/fields
tag=$1
d=$base/$tag
cp -r "$src" "$d"
mkdir "$d.objects"
sed -i -e "s@\.\./\.\./\.\./\.\./@$root/@g" -e "s@\"\.\./\.\./RE-@\"$root/research/work-items/RE-@g" "$d/Cargo.toml"
f=$d/src/bin/fields.rs
echo '#[derive(Serialize)] struct ByUser {user: Address, usd: Units}' >>"$f"
head -10 "$packet/quorum.rs" >>"$f"
echo 'write_vote!(by_user, ByUser); write_vote!(by_destination, UsdMove);' >>"$f"
sed -i '/fn main() {/a\    ser_extra::<ByUser>(); black_box(by_user as *const ()); black_box(by_destination as *const ());' "$f"
v="$PWD/src/node-runtime/vendor/serde_json-1.0.154"
export CARGO_TARGET_DIR="$base/action-lib" CARGO_INCREMENTAL=0 KEEP="$d.objects"
export RUSTFLAGS="--remap-path-prefix=$v=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
cargo +1.95.0 rustc --release --offline --locked -j3 --target x86_64-unknown-linux-gnu --manifest-path "$d/Cargo.toml" --bin fields -- -Ccodegen-units=$2 "-Clinker=$PWD/research/work-items/RE-001-node115-five-record-names/keep.sh"
)
