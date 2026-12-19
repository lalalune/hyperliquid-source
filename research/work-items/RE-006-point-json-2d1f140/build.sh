set -eu
base=research/work-items/RE-006-node115-orderbook-hyperliquidity-points
d=work/i83/point/harness
mkdir -p "$d"
cp -r "$base/harness/." "$d/"
sed -i 's|../../RE-012-|../../../../research/work-items/RE-012-|g' "$d/Cargo.toml"
cat > "$d/src/main.rs" <<'RS'
use orderbook_hyperliquidity_points::*;
use std::hint::black_box;
use serde::ser::SerializeMap;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    type Map = serde_json::ser::Compound<'static, &'static mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>;
    black_box(<Map as SerializeMap>::serialize_entry::<str,Px> as *const ());
    black_box(<Map as SerializeMap>::serialize_entry::<str,Option<u64>> as *const ());
    black_box(serde_json::to_vec_pretty::<Vec<OrderSzPoints>> as *const ());
    black_box(serde_json::to_vec_pretty::<node115_alt_trading_action_serialize::Action> as *const ());
    black_box(wide as fn(&mut Vec<u64>, usize));
}
fn wide(v: &mut Vec<u64>, extra: usize) { v.reserve(extra); }
RS
RUSTFLAGS='-C save-temps' cargo +1.95.0 rustc --release --offline --locked -j 4 --target-dir "work/i83/point-$1" --bin hyp --manifest-path "$d/Cargo.toml" -- -Cmetadata=orderbook
