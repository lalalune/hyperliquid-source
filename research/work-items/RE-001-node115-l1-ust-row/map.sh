set -eu
dir=$1
packet=$(dirname "$0")
src=research/work-items/RE-002-node115-vendored-p16-alt-instances/harness
mkdir "$dir"
cp -r "$src" "$dir/"
sed -i 's@../../RE-001-node115-alt@../../../../research/work-items/RE-001-node115-alt@' "$dir/harness/Cargo.toml"
p="$dir/harness/l/src/p16.rs"
sed -i 's/SeqMap<exch::BoleToken, WideTokenParams>/SeqMap<User, at_40630d0::UserState>/' "$p"
sed -n '5,/^}/p' research/work-items/RE-002-node115-serde-user-abstraction/probe/src/main.rs | sed 's/derive(Deserialize)/derive(De)/' >> "$p"
sed '/^type Entry/,$d;s/derive(Deserialize, Default)/derive(De, Default)/' "$packet/row.rs" >> "$p"
if [[ ${2:-} != plain ]]; then
from=research/work-items/RE-001-node115-foundation-p07-seqmap-rmp-readers/harness/l/src/exch.rs
to="$dir/harness/l/src/exch.rs"
test ! -e "$to.orig"
cp "$to" "$to.orig"
sed -n '43,47p' "$from" | grep -v '^#' >> "$to"
sed -i '/^        d.deserialize_seq(Pairs/i\        std::hint::black_box((lookup::<K, V, S> as fn(_, _) -> _, change::<K, V, S> as fn(_, _) -> _, forget::<K, V, S> as fn(_, _) -> _));' "$to"
fi
cargo +1.95.0 rustc -j4 --manifest-path "$dir/harness/Cargo.toml" -p alt_trading_json_decode_bin --release --features second --offline --locked --target-dir "$dir/output" -- -Csave-temps
mkdir "$dir/output/objects"
ln "$dir"/output/release/deps/*alt_trading_json_decode-*rcgu.o.rcgu.o "$dir/output/objects/"
