#!/usr/bin/env bash
# Run from the repository root on Linux x86-64. Outputs are compile-only.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir "${1:?new output directory}"
out=$(cd "$1" && pwd)
base=research/work-items/RE-009-i3910-tuple41
cp "$here/driver.rs" "$out/driver.rs"
sha256sum --check --quiet "$base/vendor.sha256"
for label in main control short; do
  case $label in
    main)    units=8 opt=2 ;;
    control) units=8 opt=3 ;;
    short)   units=4 opt=3 ;;
  esac
  echo "$label driver opt-level=$opt codegen-units=$units"
  sed -e "s@--crate-type=staticlib@-Copt-level=$opt --crate-type=staticlib@" \
      -e "s/^compile main 01a9a8c4f355cbad 4476ca55770fb53a$/compile main 01a9a8c4f355cbad 4476ca55770fb53a $units/" \
      "$base/compile.sh" >"$out/run.sh"
  bash "$out/run.sh" "$PWD" "$out/$label"
done
python3 -B "$here/capture.py" "$out/compiler.json" main="$out/main/main" \
  control="$out/control/main" short="$out/short/main"
