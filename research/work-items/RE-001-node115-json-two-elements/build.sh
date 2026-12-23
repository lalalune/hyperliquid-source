set -eu
d=research/work-items/RE-012-i3921-info-api-outcome-meta-115
p=work/$1
mkdir "$p"
cp -r "$d"/{Cargo.toml,Cargo.lock,src} "$p/"
sed -i '/^        \[Side; 2\],/a\        [Scale; 2],' "$p/src/main.rs"
sed -i '/fn main() {/a\    black_box(<[Side;2] as Serialize>::serialize::<\&mut serde_json::Serializer<\&mut Vec<u8>>> as *const ());\n    black_box(<[Scale;2] as Serialize>::serialize::<\&mut serde_json::Serializer<\&mut Vec<u8>>> as *const ());' "$p/src/main.rs"
(cd "$p"; RUSTFLAGS="" cargo +1.95.0 rustc -j3 --release --offline --locked --bin info_outcomes -- -C save-temps)
