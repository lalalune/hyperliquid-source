"""Move one source coordinate at a time. This module never reads an ELF."""
from hashlib import sha256
from pathlib import Path
import subprocess
import sys


ROOT = Path("research/work-items/RE-009-i3910-marker-reference")
BASE = "base/src/fu.rs"
DB = "db/src/db_hub.rs"
SITES = {
    "directory": (DB, "fu::ensure_directory(dir).unwrap();", "unwrap"),
    "lookup": (DB, "let db: &rocksdb::DB = &***hub.dbs.get(&shard).unwrap();", "unwrap"),
    "checkpoint": (DB, "create_checkpoint(db, &path).unwrap();", "unwrap"),
    "touch": (BASE, "touch(path)", "touch"),
}
MODES = [f"{key}-{axis}" for key in SITES for axis in ("line", "column")]


def unique_line(lines, pattern):
    index, = [i for i, line in enumerate(lines) if line.strip() == pattern]
    return index


def points(files):
    result = {}
    for key, (path, pattern, token) in SITES.items():
        text = files[path]
        if text.count(pattern) != 1:
            raise ValueError("ambiguous Rust source site")
        i = text.index(pattern) + pattern.index(token)
        result[key] = (text.count("\n", 0, i) + 1, i - text.rfind("\n", 0, i))
    return result


def variant(original, mode):
    if mode in ("natural", "repeat"):
        return original.copy()
    if mode not in MODES:
        raise ValueError(mode)
    key, coordinate = mode.split("-")
    path, pattern, _ = SITES[key]
    lines = original[path].splitlines(keepends=True)
    i = unique_line(lines, pattern)
    if coordinate == "column":
        lines[i] = " " + lines[i]
    elif key == "directory":
        # Make room above the next site without moving it.
        lines[i-2] = lines[i-2].rstrip("\n")
        lines[i] += "\n"
    else:
        # Move the opening or closing brace onto this line.
        if lines[i+1].strip() not in ("{", "}"):
            raise ValueError("unexpected following token")
        lines[i] = "\n" + lines[i].rstrip("\n")
    revised = original.copy()
    revised[path] = "".join(lines)
    if "".join(revised[path].split()) != "".join(original[path].split()):
        raise ValueError("non-whitespace edit")
    return revised


def sweep(folder):
    root = folder / "graph" / ROOT
    files = {f: (root / f).read_text(encoding="utf-8") for f in (BASE, DB)}
    if files != {f: (ROOT / f).read_text(encoding="utf-8") for f in files}:
        raise ValueError("expected natural inputs")
    if folder == Path.cwd() or not folder.is_dir() or (root / BASE).samefile(ROOT / BASE):
        raise ValueError("requires private sources")
    try:
        for mode in [*MODES, "repeat"]:
            revised = variant(files, mode)
            for f, text in revised.items():
                if text != (root / f).read_text(encoding="utf-8"):
                    (root / f).write_text(text, encoding="utf-8")
            print(mode, *[sha256(v.encode()).hexdigest() for v in revised.values()], flush=True)
            subprocess.run(["bash", str(Path(__file__).with_name("compile.sh")), str(folder), mode],
                           check=True)
    finally:
        for f, text in files.items():
            if text != (root / f).read_text(encoding="utf-8"):
                (root / f).write_text(text, encoding="utf-8")


if __name__ == "__main__":
    sweep(Path(sys.argv[1]).resolve())
