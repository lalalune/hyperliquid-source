set -eu
name=$1
dst="work/json5/$name/probes/state"
mkdir -p "$(dirname "$dst")"
test ! -e "$dst"
cp -R research/work-items/RE-008-alt-state-type-decoders/harness/state "$dst"
printf '\n[profile.release.package.alt_state_decode]\ncodegen-units = %d\n' "$2" >> "$dst/Cargo.toml"
python3 - "$dst/l/src/lib.rs" <<'PY'
import sys,pathlib
p=pathlib.Path(sys.argv[1])
s=p.read_text()
i=s.index('    io_error_users();',s.index('#[cfg(not(any(feature = "full", feature = "misc")))]'))
s=s[:i]+'''    io_error_users();
    use_it::<Option<std::net::Ipv4Addr>>(b);
    use_it::<Vec<std::net::Ipv4Addr>>(b);
    let s = std::str::from_utf8(b).unwrap_or("");
    let mut d = serde_json::Deserializer::from_str(s);
    for _ in 0..2 {
        let _ = std::hint::black_box(NodeIp::deserialize(&mut d));
    }
    let _ = std::hint::black_box(NodeIp::deserialize(&mut d).ok());
'''+s[s.index('\n}',i):]
p.write_text(s)
PY
export CARGO_TARGET_DIR="$PWD/work/json5/$name"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true -C llvm-args=-import-instr-limit=70"
cd "$dst"
cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu -j1 --features "$3"
