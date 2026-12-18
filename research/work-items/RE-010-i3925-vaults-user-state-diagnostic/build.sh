set -eu
d=$1
out=$2
mkdir -p "$out"
p=research/work-items/RE-010-i3925-vaults-debug-tables
deps="$d/x86_64-unknown-linux-gnu/release/deps"
sed '/^fn main()/,$d' "$p/fields.rs" > "$out/limited.rs"
cat >>"$out/limited.rs" <<'RS'
mod base {
    include!(concat!(env!("PWD"), "/src/node115-base/src/limited_display.rs"));
}
fn main() {
    type Row = &'static &'static UserState;
    black_box(<base::LimitedDisplay<Row> as fmt::Debug>::fmt as fn(&base::LimitedDisplay<Row>, &mut fmt::Formatter<'_>) -> fmt::Result);
}
RS
rustc +1.95.0 -C codegen-units=2 -C opt-level=3 -C overflow-checks=yes \
  -C lto=thin -C save-temps --edition=2021 --target x86_64-unknown-linux-gnu \
  -L dependency="$d/release/deps" -L dependency="$deps" \
  --extern chrono="$(echo "$deps"/libchrono-*.rlib)" --out-dir "$out" "$out/limited.rs"
