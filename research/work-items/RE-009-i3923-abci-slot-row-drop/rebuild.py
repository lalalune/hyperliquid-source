"""Static link of the existing ABCI batch probe with ordinary Rust row destruction."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-i3923-abci-slot-batch"))
import build as batch
from revm import build, require
import shutil


def model(source):
    src = batch.model(source)
    src = src.replace("use std::mem::ManuallyDrop;", "")
    src = src.replace("ScanError, Holder, SlotKey", "ScanError, SlotKey")
    src = src.replace("Result<V, Holder>", "Result<V, ScanError>")
    src = src.replace("Holder(ManuallyDrop::new(ScanError::Owned4(", "ScanError::Owned4(")
    return src.replace(".into_bytes(),\n        )))", ".into_bytes(),\n        )")


def configure(p, commands):
    batch.scan.COLD = True
    db = batch.scan.configure(p, commands)
    err = p / "rowerror.rs"
    err.write_text(err.read_text(encoding="utf-8").split("pub(super) unsafe fn release_error")[0].rstrip()+"\n", encoding="utf-8")
    shutil.copy(HERE / "rows.rs", p / "rows.rs")
    return db


def compare(p, node, target, source, commands):
    batch.dest = dest
    batch.compare(p, node, target, source, commands)
    for obj in p.glob("linked.rows18*.rcgu.o"):
        shutil.copy(obj, dest / obj.name)


if __name__ == "__main__":
    dest = Path(sys.argv[1])
    require(dest.resolve().is_relative_to(Path("work").resolve()) and not dest.exists(), "fresh work directory")
    this = sys.modules[__name__]
    build(None, None, this, True, this)
