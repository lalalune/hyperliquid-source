#!/usr/bin/env bash
# From the repository root. First build the locked library with tokio39/deps.sh.
set -euo pipefail
src=$(dirname "$(realpath "$0")")
d=$(realpath "$1/release/deps")
export KEEP=$(realpath -m "$2")
units=$3
td=research/work-items/RE-002-node115-part-vendored-crates-13-tokio-archive-stage/harness/n/src
mkdir -p "$KEEP/rustc"
cp "$td/arch.rs" "$src/probe.rs" "$KEEP/"
cat > "$KEEP/objects" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
for arg in "$@"; do
  case "$arg" in
    *tokio-*.rcgu.o|*probe.probe*.rcgu.o) cp "$arg" "$KEEP/" ;;
  esac
done
EOF
chmod +x "$KEEP/objects"
tokio=("$d"/libtokio-*.rlib)
jem=("$d"/libjem_abi-*.rlib)
rustc +1.95.0 -vV
echo "codegen-units $units"
(cd "$KEEP";sha256sum *.rs)
rustc +1.95.0 --edition=2021 --crate-name probe --extern tokio="$tokio" --extern jem_abi="$jem" \
  -L dependency="$d" -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units="$units" \
  --remap-path-prefix="$KEEP=/src/probe" --remap-path-prefix="$PWD=/src" \
  -Clinker="$KEEP/objects" --out-dir "$KEEP/rustc" "$KEEP/probe.rs"
(cd "$KEEP";sha256sum *.rcgu.o)
