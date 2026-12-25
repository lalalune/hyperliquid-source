set -eu
p=$(dirname "$0")
base=research/work-items/RE-008-fam-a-order-decoders
triple=x86_64-unknown-linux-gnu
out=$PWD/work/$1
mkdir "$out"
mkdir "$out"/model
cp -R "$base/state" "$out/model/state"
cp -R src/node-runtime/vendor/serde_derive-1.0.229 "$out/model/derive"
s=$out/model/state
sed -i 's|../../../../src/node-runtime/vendor/serde_derive-1.0.229|../derive|' "$s/Cargo.toml"
# Use a named DeserializeSeed for the Time field in both representations.
python3 - "$out/model/derive/src/de.rs" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text()
old = "quote!(#func(&mut __seq)?)"
assert s.count(old) == 1
p.write_text(s.replace(old, '''if params.local == "Reserve" && quote!(#field_ty).to_string() == "Time" {
                        quote!({
                            _serde::de::SeqAccess::next_element_seed(
                                &mut __seq, TimeSeed::<#field_ty, ()>(std::marker::PhantomData)
                            )?
                        })
                    } else { quote!(#func(&mut __seq)?) }'''))
PY
sed -i 's/pub ltv: Option<u64>/pub ltv: Option<Ltv>/' "$s/l/src/exch.rs"
echo "#[derive(De)] pub struct Ltv(pub u64);" >> "$s/l/src/exch.rs"
sed -i 's/pub struct LegMap<T>(pub \[T; 2\]);/pub struct LegMap<T>(pub Pair<T>);\n#[derive(De)] pub struct Pair<T>(pub [T; 2]);/' "$s/l/src/exch.rs"
sed -i '/leg_to_state: LegMap<ReserveLegState>/s/Option<NonZeroU64>/Option<UsdcPx>/g' "$s/l/src/exch.rs"
python3 -B "$p/map.py" "$out"
sed -i 's/alias = "yearly_rate_curve", default/alias = "yearly_rate_curve"/' "$s/l/src/exch.rs"
if [ "${3:-required}" = required ]; then
    sed -i 's/alias = "ltv", default/alias = "ltv"/' "$s/l/src/exch.rs"
else
    test "$3" = default
fi
cat "$p/seed.rs" >> "$s/l/src/exch.rs"
export CARGO_TARGET_DIR="$out/cargo" RUSTFLAGS="-Csymbol-mangling-version=v0"
cargo +1.95.0 build --manifest-path "$s/l/Cargo.toml" --target "$triple" --release --locked --offline -j5
dep=$out/cargo/$triple/release/deps
sed '/^fn main()/,$d' "$s/b/src/main.rs" >"$out/probe.rs"
cat "$p/probe.rs" >>"$out/probe.rs"
args=()
for k in serde rmp_serde fam_a_decode; do
    f=("$dep"/lib"$k"-*.rlib)
    test "${#f[@]}" = 1
    args+=(--extern "$k=${f[0]}")
done
jem=("$2"/"$triple"/release/build/tikv-jemalloc-sys-*/out/lib/libjemalloc_pic.a)
rustc +1.95.0 --edition=2021 --crate-type=lib -Copt-level=3 --emit=obj -o "$out/clock.o" research/work-items/RE-006-book-readers-31f1170/clock.rs
rustc +1.95.0 --edition=2021 --target="$triple" -Copt-level=3 -Coverflow-checks=on -Csymbol-mangling-version=v0 --out-dir "$out" -L dependency="$dep" -L dependency="$out/cargo/release/deps" -Clto=thin -Csave-temps "${args[@]}" --crate-name probe -Ccodegen-units=4 -Clink-arg="${jem[0]}" -Clink-arg="$out/clock.o" "$out/probe.rs"
