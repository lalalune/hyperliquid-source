set -eu
T=CritMsgIgnores A=BugAlertAcks
if [ "${2:-}" = vec ]; then T="Vec<Ignore>" A="Vec<BugAlertAck>"; fi
d="$1"
cp -r research/work-items/RE-010-alt-trading-state-json-decoders/harness "$d"
sed -i "s|../../../../src/|$PWD/src/|g;s|../../RE-001-|$PWD/research/work-items/RE-001-|g" "$d/Cargo.toml"
sed -i 's|node-runtime/vendor/serde_json-|global-constants/vendor/serde_json-|g;s/1\.0\.154/1.0.152/g' "$d"/{Cargo.toml,Cargo.lock,b/Cargo.toml,l/Cargo.toml}
cat >>"$d/l/src/lib.rs" <<'RS'

#[derive(serde::Deserialize)]
#[repr(C)]
struct BugAlertAck {
    code_location: String,
    last_seen_before: DateTime,
}
const _: () = assert!(std::mem::size_of::<BugAlertAck>() == 40);

#[derive(serde::Deserialize)]
struct Ignore {
    until: DateTime,
    required_matches: Vec<String>,
}
const _: () = assert!(std::mem::size_of::<Ignore>() == 40);

#[derive(serde::Deserialize)]
struct CritMsgIgnores(Vec<Ignore>);

#[derive(serde::Deserialize)]
struct BugAlertAcks(Vec<BugAlertAck>);
RS
sed -i "/pub fn exercise_all(b: .*{/a\\    use_it::<$A>(b); use_it::<$T>(b);" "$d/l/src/lib.rs"
json="$PWD/src/global-constants/vendor/serde_json-1.0.152"
export RUSTFLAGS="--remap-path-prefix=$json=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
CARGO_INCREMENTAL=0 cargo +1.95.0 rustc --offline --locked -j4 --manifest-path "$d/b/Cargo.toml" --features second --release --target-dir "$d/out" -- -Csave-temps -Clinker=true
