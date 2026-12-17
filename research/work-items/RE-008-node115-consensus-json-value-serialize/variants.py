#!/usr/bin/env python3
"""Controls: rebuild the harness with one configuration choice reverted and report whether each #115 body
still compares relocation-qualified. Only cargo/rustc run; nothing is executed."""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify

OPT2 = "[profile.release.package.cons]\nopt-level = 2\n"
JEMALLOC = "static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;"
VARIANTS = [
    ("baseline (packet harness)", []),
    ("model crate at opt-level 3 (override removed)", [("Cargo.toml", OPT2, "")]),
    ("system allocator (no tikv-jemallocator global allocator)",
     [("app/src/main.rs", JEMALLOC, "static ALLOC: std::alloc::System = std::alloc::System;")]),
    ("hashbrown without inline-more",
     [("cons/Cargo.toml", "features = [\"inline-more\"]", "features = []"),
      ("app/Cargo.toml", "features = [\"inline-more\"]", "features = []")]),
]


def run(edits, tmp):
    h = Path(tmp) / "harness"
    shutil.copytree(HERE / "harness", h)
    cargo = (h / "Cargo.toml").read_text()
    (h / "Cargo.toml").write_text(cargo.replace("\"../../../../src/", "\"" + str(verify.ROOT / "src") + "/")
                                  .replace("\"vendor/", "\"" + str(HERE / "harness/vendor") + "/"))
    for path, old, new in edits:
        text = (h / path).read_text()
        verify.check(text.count(old) >= 1, ("variant edit", path, old))
        (h / path).write_text(text.replace(old, new))
    subprocess.run(verify.BUILD[:-1] + ["-q"], cwd=h, check=True, capture_output=True,
                   env=dict(verify.os.environ, CARGO_TARGET_DIR=str(Path(tmp) / "target")))
    return verify.Elf((Path(tmp) / "target/release/msg").read_bytes())


def main():
    target = verify.Elf((verify.ROOT / "artifacts/node/115/hl-node").read_bytes())
    ends = dict((f["start"], f["end"]) for f in verify.eh_frame_records(target.data)[1])
    for label, edits in VARIANTS:
        with tempfile.TemporaryDirectory(dir=verify.ROOT / "work") as tmp:
            elf = run(edits, tmp)
        row = []
        for t in verify.TARGETS:
            actual = target.read(t["start"], ends[t["start"]] - t["start"])
            sizes = sorted(s for n, k, v, s in elf.syms if k == 2 and t["token"] in n)
            ok = False
            if len(actual) in sizes:
                n, va, s = verify.function(elf, t["token"], len(actual))
                rel = verify.relocs(elf, va, s)
                fields = [dict(offset=r["offset"], type=r["type"], width=4, addend=r["addend"]) for r in rel]
                try:
                    ok = verify.compare(elf.read(va, s), actual, fields)["relocation_qualified"]
                except ValueError:
                    ok = False
            row.append("%#x (%d B): harness sizes %s, %s" % (t["start"], len(actual), sizes,
                                                           "relocation-qualified" if ok else "NOT equal"))
        print("%s: %s" % (label, "; ".join(row)))


if __name__ == "__main__":
    main()
