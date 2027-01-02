"""Exercise the new failure distinctions in an isolated copy of node115-db."""
from pathlib import Path
import shutil
import subprocess
import tempfile

with tempfile.TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp).resolve()
    src = root / "src"
    src.mkdir()
    for dep in sorted(Path("src").resolve().iterdir()):
        if dep.name != "node115-db":
            (src / dep.name).symlink_to(dep)
    (root / "research").symlink_to(Path("research").resolve())
    db = src / "node115-db"
    shutil.copytree("src/node115-db", db, ignore=shutil.ignore_patterns("target"))
    restore = db / "src/db_home/restore.rs"
    original = restore.read_text()
    for old, new in [
        ("baseline", ""),
        ("RestoreFailure::PrepareLive", "RestoreFailure::LiveCopy"),
        ("RestoreFailure::LiveCopy", "RestoreFailure::Backup"),
        ("RestoreFailure::Sidecar", "RestoreFailure::Backup"),
        ("(302, 106)", "(302, 21)"),
        ("(291, 88)", "(291, 13)"),
        ("(310, 34)", "(309, 29)"),
    ]:
        if new and original.count(old) != 1:
            raise ValueError(old)
        restore.write_text(original.replace(old,new) if new else original)
        run = subprocess.run(["cargo","test","--locked","--offline","--manifest-path",
                              str(db/"Cargo.toml"),"--test","restore","replay_distinguishes"],
                             text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        result = "FAILED" if new else "ok"
        if run.returncode != (101 if new else 0) or "test result: "+result not in run.stdout:
            raise RuntimeError(run.stdout[-1000:])
        print(old, new, run.returncode, result, flush=True)
