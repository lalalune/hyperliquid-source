#!/usr/bin/env python3
"""patch.py ROOT PLAN CRATE DEST: print the manifest to build for one plan.json build.

Without "patch" it is the harness manifest itself. With "patch" the harness directory is copied to DEST, the
replacement {file, old, new} is applied once (it must occur exactly once), and every Cargo path that leads out of the
harness is made absolute, so the copy builds the same crates as the original apart from the patched lines.
A build may also list "vendor" entries {from, to}: the repository directory `from` is copied to DEST/`to` before the
patches run, so a patch can change a vendored crate that the harness Cargo.toml then points at.
"""
import json
import os
import re
import shutil
import sys
from pathlib import Path

root, plan, crate, dest = Path(sys.argv[1]), json.loads(Path(sys.argv[2]).read_text()), sys.argv[3], Path(sys.argv[4])
build = next(b for b in plan["builds"] if b["crate"] == crate)
manifest = root / build["manifest"]
if "patch" not in build:
    print(manifest)
    sys.exit(0)
src = manifest.parent
if dest.exists():
    shutil.rmtree(dest)
shutil.copytree(src, dest, ignore=shutil.ignore_patterns("target"))
for toml in sorted(dest.rglob("Cargo.toml")):
    orig = src / toml.relative_to(dest)

    def fix(m):
        p = (orig.parent / m[2]).resolve()
        inside = p == src.resolve() or src.resolve() in p.parents
        return m[1] + (m[2] if inside else str(p)) + m[3]
    toml.write_text(re.sub(r'(path\s*=\s*")([^"]+)(")', fix, toml.read_text()))
for v in build.get("vendor", []):
    shutil.copytree(root / v["from"], dest / v["to"], ignore=shutil.ignore_patterns("target"))
for p in build["patch"] if isinstance(build["patch"], list) else [build["patch"]]:
    f = dest / p["file"]
    text = f.read_text()
    if text.count(p["old"]) != 1:
        sys.exit(f"patch text occurs {text.count(p['old'])} times in {p['file']}")
    f.write_text(text.replace(p["old"], p["new"]))
print(dest / "Cargo.toml")
