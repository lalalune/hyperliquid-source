#!/bin/bash
# Source faults in the info-api tokenConciseAnnotations answer: each must fail
# token_concise_annotations_115.
# Restores the file after each one. Run from the repository root.
set -u
T="env CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml --test token_concise_annotations_115"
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
# Hidden tokens listed (no 0x294cb00 class skip).
fault $H "                        .filter(|(tok, _)| !self.snapshot.hidden_tokens.contains(tok))\n" ''
check $H concise-unfiltered
# Empty keywords written as [].
fault $E '        if !self.keywords.is_empty() {\n            out.push_str(r#",\"keywords\":"#);\n            write_str_slice(out, &self.keywords);\n        }\n        out.push(\x27}\x27);\n    }\n}' '        out.push_str(r#",\"keywords\":"#);\n        write_str_slice(out, &self.keywords);\n        out.push(\x27}\x27);\n    }\n}'
check $E empty-keywords-written
# Description written in the concise form.
fault $E '        out.push_str(r#"{\"category\":"#);\n        write_json_str(out, &self.category);\n        if let Some(dn) = &self.display_name {\n            out.push_str(r#",\"displayName\":"#);\n            write_json_str(out, dn);\n        }\n        if !self.keywords' '        out.push_str(r#"{\"category\":"#);\n        write_json_str(out, &self.category);\n        out.push_str(r#",\"description\":"#);\n        write_json_str(out, &self.description);\n        if let Some(dn) = &self.display_name {\n            out.push_str(r#",\"displayName\":"#);\n            write_json_str(out, dn);\n        }\n        if !self.keywords'
check $E concise-description
git diff --stat -- $H $E
echo controls done
