#!/usr/bin/env bash
set -euo pipefail
src=$(dirname "$(realpath "$0")")
d=$(realpath "$1/release/deps")
export KEEP=$(realpath -m "$2")
units=$3
td=${ARCHIVE_ROWS:-research/work-items/RE-009-node115-archive-poll-drop/harness/src}
mkdir -p "$KEEP/rustc"
cp "$td"/{evm,row}.rs "$src/main.rs" "$KEEP/"
cp "$src/typed.rs" "$KEEP/lib.rs"
if [[ ${USERS:-0} == 1 ]]; then
    cat "$src/users.rs" >> "$KEEP/lib.rs"
    sed -i '/^fn main() {/a\    rangecrate::users();' "$KEEP/main.rs"
fi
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
rlib() {
    local name=$1 version=$2 path=$3
    shift 3
    rustc +1.95.0 --crate-name "$name" --edition="$version" --crate-type=rlib -Cembed-bitcode=yes -Ccodegen-units=1 "$path" -Copt-level=3 -Coverflow-checks=yes --out-dir "$KEEP/rustc" --remap-path-prefix="$PWD=/src" -Awarnings "$@"
}
rlib anyhow 2018 src/node115-base/vendor/anyhow-1.0.86/src/lib.rs --cfg 'feature="std"'
rlib bytes 2021 src/node115-l1-block-number-precompile/vendor/bytes-1.11.1/src/lib.rs --cfg 'feature="std"'
rlib once_cell 2021 src/node115-db/vendor/once_cell-1.21.4/src/lib.rs --cfg 'feature="std"' --cfg 'feature="alloc"' --cfg 'feature="race"'
flags+=(-L dependency="$KEEP/rustc" --extern anyhow="$KEEP/rustc/libanyhow.rlib" --extern bytes="$KEEP/rustc/libbytes.rlib" --extern once_cell="$KEEP/rustc/libonce_cell.rlib")
rustc +1.95.0 --crate-name rangecrate --crate-type=rlib -Cembed-bitcode=yes -Ccodegen-units="$units" \
  "${flags[@]}" "$KEEP/lib.rs"
rustc +1.95.0 --crate-name app --extern rangecrate="$KEEP/rustc/librangecrate.rlib" -Clto=thin \
  -Ccodegen-units=1 -Clinker="$KEEP/objects" "${flags[@]}" "$KEEP/main.rs"
(cd "$KEEP";sha256sum *.rcgu.o)
