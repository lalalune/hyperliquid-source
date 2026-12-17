set -eu
cd "$(dirname "$0")"
T=../../../../work/exchange115/probe3
RUSTFLAGS="-C symbol-mangling-version=v0 -C link-arg=-Wl,--unresolved-symbols=ignore-all" \
  cargo +1.95.0 build --release -q --target-dir "$T" 2>/dev/null
python3 cmp3.py "$T/release/libexch.so" "$T/release/libsingle.so"
