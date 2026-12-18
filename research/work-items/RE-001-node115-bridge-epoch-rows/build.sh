set -eu
dst=work/bepoch12/$1/probes/state
mkdir -p "$(dirname "$dst")"
test ! -e "$dst"
cp -R research/work-items/RE-008-alt-state-type-decoders/harness/state "$dst"
python3 - "$dst/l/src/lib.rs" <<'PY'
import sys,pathlib
p=pathlib.Path(sys.argv[1])
s=p.read_text()
i=s.index('    io_error_users();',s.index('#[cfg(not(any(feature = "full", feature = "misc")))]'))
s=s[:i]+'''    io_error_users();
    use_it::<bridge::Bridge2>(b);
'''+s[s.index('\n}',i):]
p.write_text(s)
PY
sed -i 's/ColdHardQuorumPolicy, u64, (), Validator/ColdHardQuorumPolicy, BridgeEpoch, (), Validator/g' "$dst/l/src/bridge.rs"
export CARGO_TARGET_DIR="$PWD/work/bepoch12/$1"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true -C llvm-args=-import-instr-limit=$2"
cd "$dst"
cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu -j2
