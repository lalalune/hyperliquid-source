#!/usr/bin/env python3
# Apply the zip_inner overlay of RE-001-node115-p06-zip-inner to the probe workspace WS (argument). MIT.
# 1. Shell declares output before cmd; 2. fu.rs gets fu_zip_inner.rs appended; 3. main.rs calls zip_inner twice.
import sys, pathlib
ws = pathlib.Path(sys.argv[1])
sh = ws / "base/src/shell.rs"
s = sh.read_text(encoding="utf-8")
old = "    pub cmd: String,\n    pub output: Output,\n"
assert old in s, "Shell field order not found"
sh.write_text(s.replace(old, "    pub output: Output,\n    pub cmd: String,\n", 1), encoding="utf-8")
fu = ws / "base/src/fu.rs"
fu.write_text(fu.read_text(encoding="utf-8") + "\n" + (pathlib.Path(__file__).parent / "fu_zip_inner.rs").read_text(encoding="utf-8"), encoding="utf-8")
mn = ws / "app/src/main.rs"
m = mn.read_text(encoding="utf-8")
anchor = "    b(base::sleep_retry::duration_from_seconds(b(1.5)));\n"
assert anchor in m, "main.rs anchor not found"
calls = ("    b(zip_inner(b(&p), b(ZipInnerArgs { silent: b(true), remove_orig: b(false) })).is_ok());\n"
         "    b(zip_inner(&p, ZipInnerArgs { silent: false, remove_orig: true }).is_ok());\n")
mn.write_text(m.replace(anchor, anchor + calls, 1), encoding="utf-8")
