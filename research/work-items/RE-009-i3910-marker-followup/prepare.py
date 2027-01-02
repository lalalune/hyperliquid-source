"""Restore the original marker inputs only in a fresh, isolated work directory."""
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BASE = Path.cwd().resolve()
PKT = Path("research/work-items/RE-009-i3910-marker-reference")
DB = Path("src/node115-db")
HIST = "e45a64d876e46dc475fd76f6cbefd76abfa68d225d6ce86bb7e5362ef507543a"
NOW = "c6ea9a7b4d550292b2583bf4409ac9f837836eb9ec9f1d30b9ce57aac9068fdc"
PATHS = (DB / "rocksdb-checkpoint/kv.rs", DB / "src/db_home/publish.rs", DB / "src/db_home/restore.rs")


def source_names():
    roots = (HERE / "roots.txt").read_text().splitlines()
    paths = subprocess.check_output(["git", "ls-files", "--", *roots], text=True).splitlines()
    skip = ("/tests/", "/benches/", "/examples/", "node115-db/archive-block/", "node115-db/checkpoint-hash/")
    return sorted(p for p in paths if p.endswith((".rs", ".toml")) and not any(s in p for s in skip))


def check_graph(folder, names, expected):
    text = "".join(f"{sha256((folder / f).read_bytes()).hexdigest()}  {f}\n" for f in names)
    got = sha256(text.encode()).hexdigest()
    if len(names) != 2473 or got != expected:
        raise ValueError(f"selected Rust inputs changed ({len(names)} entries, {got})")
    print(len(names), got, flush=True)


def main(out):
    names = source_names()
    check_graph(BASE, names, NOW)
    out.mkdir(parents=True, exist_ok=False)
    work = out / "run"
    (work / "work").mkdir(parents=True)
    (work / DB).mkdir(parents=True)
    for name in ("artifacts", "tools", "research"):
        (work / name).symlink_to(BASE / name, target_is_directory=True)
    for src in sorted((BASE / "src").iterdir()):
        if src != BASE / DB:
            (work / "src" / src.name).symlink_to(src)
    for src in sorted((BASE / DB).iterdir()):
        dest = work / DB / src.name
        if src.name in ("src", "rocksdb-checkpoint"):
            shutil.copytree(src, dest, ignore=shutil.ignore_patterns("target", "work"))
        else:
            dest.symlink_to(src)
    subprocess.run(["patch", "-p0", "--batch", "--fuzz=0", "-i", str(HERE / "history.diff")],
                   cwd=work, check=True)
    check_graph(work, names, HIST)
    for rel in PATHS:
        dest = out / "historical" / rel
        dest.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(work / rel, dest)
    for row in (work / PKT / "PINNED.sha256").read_text().splitlines():
        if sha256((work / row[66:]).read_bytes()).hexdigest() != row[:64]:
            raise ValueError(row[66:])
    print("Historical PINNED.sha256 verified in isolated tree")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
