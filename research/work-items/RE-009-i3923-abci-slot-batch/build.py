"""Build a non-executable comparison image with the existing locked scan inputs."""
import json
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-i3923-abci-lthash-arc-link"))
import scan
from revm import build, require, sha

scan.ROWS = scan.ITERATOR = True
scan.COLD = False


def model(source):
    src = scan.model(source)
    first = src.index("mod builders {")
    last = src.index("    pub(super) fn get(", first)
    return src[:first] + (HERE / "parts.rs").read_text(encoding="utf-8") + src[last:]


def configure(p, commands):
    db = scan.configure(p, commands)
    cmd = commands[-1]
    cmd[cmd.index("-Ccodegen-units=5")] = "-Ccodegen-units=3"
    return db


def compare(p, node, target, source, commands):
    # Keep the linked file and the caller crate objects for offline review.
    dest.mkdir(parents=True)
    files = [p/"linked", p/"linked.rs", p/"rows.rs", p/"rowerror.rs", p/"allocator.rs",
             *sorted(p.glob("linked.linked*.rcgu.o"))]
    for f in files:
        shutil.copy(f, dest/f.name)
    record = dict(commands=commands[:2]+commands[2]+commands[3:],
                  inputs={f.name: sha(f.read_bytes()) for f in files if f.suffix == ".rs"})
    (dest/"build.json").write_text(json.dumps(record, indent=1)+"\n", encoding="utf-8")


if __name__ == "__main__":
    dest = Path(sys.argv[1])
    require(dest.resolve().is_relative_to(Path("work").resolve()) and not dest.exists(), "fresh work directory")
    this = sys.modules[__name__]
    build(None, None, this, True, this)
