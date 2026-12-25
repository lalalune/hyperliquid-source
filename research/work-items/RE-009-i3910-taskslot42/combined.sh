#!/usr/bin/env bash
set -euo pipefail
src=$(dirname "$(realpath "$0")")
d=$(realpath "$1/release/deps")
export KEEP=$(realpath -m "$2")
units=$3
td=research/work-items/RE-002-node115-part-vendored-crates-13-tokio-archive-stage/harness/n/src
mkdir -p "$KEEP/rustc"
cp "$td/arch.rs" "$src/lib.rs" "$src/main.rs" "$KEEP/"
tasks=research/work-items/RE-002-node115-deps-wave-tasks/src
cp "$tasks"/{structs,blocks}.rs "$KEEP/"
cat "$tasks/lib.rs" "$src/lib.rs" > "$KEEP/lib.rs"
sed -i '/^fn main() {/a\    std::hint::black_box(rangecrate::run as fn(u64));' "$KEEP/main.rs"
cat > "$KEEP/objects" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
for arg in "$@"; do
  case "$arg" in
    *tokio-*.rcgu.o|*rangecrate*.rcgu.o|*app.app*.rcgu.o) cp "$arg" "$KEEP/" ;;
  esac
done
EOF
chmod +x "$KEEP/objects"
tokio=("$d"/libtokio-*.rlib)
jem=("$d"/libjem_abi-*.rlib)
rustc +1.95.0 -vV
echo "codegen-units $units"
(cd "$KEEP";sha256sum *.rs)
flags=(--edition=2021 --extern tokio="$tokio" --extern jem_abi="$jem" -L dependency="$d"
       -Copt-level=3 -Coverflow-checks=yes --remap-path-prefix="$KEEP=/src/probe"
       --remap-path-prefix="$PWD=/src" --out-dir "$KEEP/rustc")
rustc +1.95.0 --crate-name rangecrate --crate-type=rlib -Cembed-bitcode=yes -Ccodegen-units="$units" \
  "${flags[@]}" "$KEEP/lib.rs"
rustc +1.95.0 --crate-name app --extern rangecrate="$KEEP/rustc/librangecrate.rlib" -Clto=thin \
  -Ccodegen-units=1 -Clinker="$KEEP/objects" "${flags[@]}" "$KEEP/main.rs"
(cd "$KEEP";sha256sum *.rcgu.o)
