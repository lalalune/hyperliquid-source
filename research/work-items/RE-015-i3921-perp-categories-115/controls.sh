#!/bin/bash
# Source faults in the info-api perpCategories / perpConciseAnnotations answers: each must fail
# perp_categories_115. Restores the file after each one. Run from the repository root.
set -u
T="env CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml --test perp_categories_115"
mkdir -p work
fault() {
    cp "$1" work/control.orig
    python3 - "$1" "$2" "$3" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2].encode().decode("unicode_escape"), sys.argv[3].encode().decode("unicode_escape")
s = open(path).read()
assert s.count(old) == 1, old
open(path, "w").write(s.replace(old, new))
PY
}
check() {
    if $T 2>&1 | grep -q "test result: FAILED"; then echo "control $2: rejected"; else echo "control $2: SURVIVED"; fi
    cp work/control.orig "$1"
}
H=src/info-api/src/handler.rs
E=src/info-api/src/response/extended.rs
# Categories written from the description instead of the stored category.
fault $H '.map(|(k, v)| (k.as_str(), v.category.as_str()))' '.map(|(k, v)| (k.as_str(), v.description.as_str()))'
check $H category-field
# Category rows in descending coin order.
fault $H '.perp_annotations\n                        .iter()\n                        .map(|(k, v)| (k.as_str(), v.category' '.perp_annotations\n                        .iter()\n                        .rev()\n                        .map(|(k, v)| (k.as_str(), v.category'
check $H category-order
# Empty categories left out.
fault $H '.map(|(k, v)| (k.as_str(), v.category.as_str()))' '.map(|(k, v)| (k.as_str(), v.category.as_str()))\n                        .filter(|(_, c)| !c.is_empty())'
check $H empty-category-skipped
# Concise form leaves out an empty displayName.
fault $E '        write_json_str(out, &self.category);\n        if let Some(dn) = &self.display_name {' '        write_json_str(out, &self.category);\n        if let Some(dn) = self.display_name.as_ref().filter(|d| !d.is_empty()) {'
check $E concise-empty-display-name
git diff --stat -- $H $E
echo controls done
