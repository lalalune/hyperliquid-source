"""Give the parent lookup of base::fu::ensure_dirs its own binding before dir. Usage: ensure_dirs.patch.py FU_RS. MIT."""
import sys
p = sys.argv[1]
s = open(p).read()
old = "    let dir = parent_dir(path).unwrap_or(path);\n"
new = "    let parent = parent_dir(path);\n    let dir = parent.unwrap_or(path);\n"
if not (s.count(old) == 1):
    raise AssertionError("ensure_dirs form not found")
open(p, "w").write(s.replace(old, new))
