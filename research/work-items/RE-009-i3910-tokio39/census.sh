#!/usr/bin/env bash
# Keep the compiler's ET_REL inputs. The linker callback never runs a probe.
set -euo pipefail
d=$(realpath "$1/release/deps")
out=$(realpath -m "$2")
name=$3
export KEEP="$out"
td=research/work-items/RE-002-node115-deps-wave-tasks
mkdir -p "$out/rustc"
cat > "$out/objects" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
for arg in "$@"; do
  case "$arg" in
    *deps_tasks*.rcgu.o|*tokio-*.rcgu.o|*direct.direct*.rcgu.o|*tasks.tasks*.rcgu.o)
      cp "$arg" "$KEEP/" ;;
  esac
done
EOF
chmod +x "$out/objects"
tokio=("$d"/libtokio-*.rlib)
tasks=("$d"/libdeps_tasks-*.rlib)
jem=("$d"/libjem_abi-*.rlib)
case "$name" in
  tasks) file=main ;;
  direct) file=direct ;;
  *) exit 1 ;;
esac
rustc +1.95.0 -vV
rustc +1.95.0 --edition=2021 --crate-name "$name" --extern tokio="$tokio" --extern deps_tasks="$tasks" \
  --extern jem_abi="$jem" -L dependency="$d" -Copt-level=3 -Coverflow-checks=yes -Clto=thin \
  -Ccodegen-units=1 --remap-path-prefix="$PWD=/src" -Clinker="$out/objects" --out-dir "$out/rustc" "$td/src/$file.rs"
(cd "$out";sha256sum *.rcgu.o)
