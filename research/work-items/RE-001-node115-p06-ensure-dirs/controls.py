#!/usr/bin/env python3
"""Controls of RE-001-node115-p06-ensure-dirs: runs the controls of RE-009-i3910-copy-file (its controls.py,
read and executed unchanged apart from its own directory) with two more ensure_dirs variants. Usage:
controls.py SCRATCH [name ...]. Each line prints copy_file (size, bytes differing outside relocations,
unmasked equal) and ensure_dirs (name, size, unmasked equal). Nothing in the repository is modified. MIT."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
CF = os.path.normpath(os.path.join(HERE, "..", "RE-009-i3910-copy-file"))
src = open(os.path.join(CF, "controls.py")).read()
src = src.replace("HERE = os.path.dirname(os.path.abspath(__file__))", "HERE = %r" % CF, 1)
extra = ("VB[\"e-letparent\"] = (ED, \"    let parent = parent_dir(path);\\n    let dir = parent.unwrap_or(path);\\n\")\n"
         "VB[\"e-letparent-path\"] = (ED, \"    let parent = Path::new(path).parent();\\n"
         "    let dir = parent.and_then(|p| p.to_str()).unwrap_or(path);\\n\")\n")
if not (src.count("for k in list(VB):") == 1):
    raise AssertionError()
src = src.replace("for k in list(VB):", extra + "for k in list(VB):", 1)
exec(compile(src, os.path.join(CF, "controls.py"), "exec"), {"__name__": "__main__", "__file__": os.path.join(CF, "controls.py")})
