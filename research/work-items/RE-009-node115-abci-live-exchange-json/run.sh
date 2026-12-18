set -eu
rustc +1.95.0 -vV
python3 -c 'import capstone,sys; print(sys.version.split()[0], capstone.__version__)'
CFLAGS=-g0 cargo +1.95.0 build --offline --locked --release -j3 --manifest-path research/work-items/RE-009-i3923-abci-json-field-writers-115/probe/Cargo.toml --target-dir work/json78
python3 -B "$(dirname "$0")/verify.py" "$@"
