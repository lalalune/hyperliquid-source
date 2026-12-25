# sourced: pk.sh PACKET: copy its harness to the scratch folder, make its paths absolute, and let cargo choose again those build
# dependencies of the allocator (libc, cc) whose locked version is not in the local registry cache
K=$PWD/$O/pk; mkdir -p "$K"; cp -R "$W/$1/harness" "$K/"
python3 - "$K/harness" "$PWD" "$K/.." <<'PY'
import re, sys
from pathlib import Path
h, root, up = map(Path, sys.argv[1:])
cache = {f.name for f in (Path.home() / ".cargo/registry/cache").glob("*/*.crate")}
for f in h.rglob("Cargo.toml"):
    s = re.sub(r"(\.\./){4,5}src/", f"{root}/src/", f.read_text())
    f.write_text(re.sub(r"(\.\./){2,3}(RE-\d)", rf"{root}/research/work-items/\2", s))
for f in h.rglob("*.rs"):
    for n in set(re.findall(r'\.\./(RE-[\w-]+)/', f.read_text())):
        if not (up / n).exists(): (up / n).symlink_to(root / "research/work-items" / n)
lock = h / "Cargo.lock"
if lock.exists():
    keep = []
    for part in re.split(r"(?=^\[\[package\]\]$)", lock.read_text(), flags=re.M):
        m = re.search(r'name = "(.+)"\nversion = "(.+)"\nsource = "registry', part)
        if m and f"{m[1]}-{m[2]}.crate" not in cache: print("unlocked", m[1], m[2])
        else: keep.append(part)
    lock.write_text("".join(keep))
PY
