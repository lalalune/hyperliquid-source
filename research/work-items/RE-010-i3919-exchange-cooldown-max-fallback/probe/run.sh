set -eu
cd "$(dirname "$0")"
T=../../../../work/exchange115/cooldown-probe
for lto in thin fat; do
  CARGO_PROFILE_RELEASE_LTO=$lto cargo +1.95.0 build --release -q --target-dir "$T/$lto" 2>/dev/null
  echo "== lto=$lto"
  python3 compare.py "$T/$lto/release/libcooldown_probe.so" 0x2c59360 273 $(cat variants.txt)
done
