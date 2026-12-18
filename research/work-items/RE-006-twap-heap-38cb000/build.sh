set -eu
for run in a b; do
 RUSTFLAGS="-C save-temps" cargo +1.95.0 build -j4 --release --locked --offline --manifest-path research/work-items/RE-006-node115-orderbook-fde-wave3/harness/Cargo.toml --target-dir "work/i75/tr-$run"
done
d=work/i75/heap
mkdir -p "$d"
cp -R work/i75tw/first-spot/harness "$d/"
cat >>"$d/harness/src/twap.rs" <<'RS'
#[derive(Serialize)]
pub struct NextSlice {
    pub next_slice_time: chrono::NaiveDateTime,
    pub user: Address,
    pub twap_id: TwapId,
}
#[derive(Serialize)]
pub struct TwapId(pub u64);
RS
sed -i '/^fn main() {/a\    black_box(f::<Vec<NextSlice>> as fn(\&_) -> _);' "$d/harness/src/main.rs"
for run in a b; do
 target=work/i75/heap-$run
 RUSTFLAGS='-C save-temps' cargo +1.95.0 rustc --release --offline --locked -j 4 --target-dir "$target" --bin named --manifest-path "$d/harness/Cargo.toml" -- -Cmetadata=orderbook
 prefix=$(find "$target/release/deps" -name 'named-*' -samefile "$target/release/named")
 mkdir -p "work/i75/fresh-$run/heap"
 cp "$prefix".named.*.rcgu.o "work/i75/fresh-$run/heap/"
done
d=work/i75/tr-seq
mkdir -p "$d"
cp -R research/work-items/RE-006-node115-orderbook-fde-wave3/harness "$d/"
sed -i 's/s.collect_map(self.iter())/s.collect_seq(self.iter())/g' "$d/harness/src/main.rs" "$d/harness/src/lib.rs"
for run in a b; do
 RUSTFLAGS="-C save-temps" cargo +1.95.0 build -j4 --release --locked --offline --manifest-path "$d/harness/Cargo.toml" --target-dir "work/i75/tr-seq-$run"
done
