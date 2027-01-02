"""Compile four single-change candidates in a private temporary DB copy."""
from hashlib import sha256
from pathlib import Path
import os
import shutil
import subprocess
import tempfile

FILE = "src/db_home/publish.rs"
FIXED = "37de02818207d07b72904499be2dc999f975e8ffd53b038a8dcd1970ed00dc75"
METHODS = [
    ("clock first", "word_then_clock_once",
     "let word = draw();\n    let elapsed = clock()",
     "let instant = clock();\n    let word = draw();\n    let elapsed = instant"),
    ("truncate negative clock", "one_nanosecond_before_epoch_is_rejected",
     '.expect("system time before Unix epoch")', '.unwrap_or_default()'),
    ("accept first invalid second", "first_unrepresentable_clock_second_is_rejected",
     "< 8_210_266_876_800", "<= 8_210_266_876_800"),
    ("lose final valid second", "last_packed_clock_instant",
     "< 8_210_266_876_800", "< 8_210_266_876_799"),
]


def main():
    root = Path.cwd() / "src"
    db = root / "node115-db"
    text = (db / FILE).read_text()
    if sha256(text.encode()).hexdigest() != FIXED:
        raise ValueError("publish.rs pin")
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp) / "src"
        work = folder / db.name
        work.mkdir(parents=True)
        for item in sorted(root.iterdir()):
            if item != db and item.is_dir():
                (folder/item.name).symlink_to(item)
        for item in sorted(db.iterdir()):
            if item.name == "src":
                shutil.copytree(item, work/item.name)
            elif item.name in ("Cargo.lock", "Cargo.toml"):
                shutil.copyfile(item, work/item.name)
            elif item.is_dir() and item.name not in ("target", "tests"):
                (work/item.name).symlink_to(item)
        env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1", CARGO_INCREMENTAL="0")
        if "CARGO_TARGET_DIR" not in env:
            env["CARGO_TARGET_DIR"] = str(Path(tmp) / "build")
        for label, case, find, replace in METHODS:
            if text.count(find) != 1:
                raise ValueError(label)
            (work / FILE).write_text(text.replace(find, replace))
            run = subprocess.run(["cargo", "+1.95.0", "test", "--lib", "--locked", "--offline",
                                  "--manifest-path", str(work/"Cargo.toml"), "name_tests", "--", "--test-threads=1"],
                                 text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
            if (run.returncode == 0 or "3 passed; 1 failed" not in run.stdout or
                    "db_home::publish::name_tests::"+case not in run.stdout.split("failures:")[-1]):
                raise ValueError(run.stdout[-1200:])
            print("PASS rejected", label, "with", case)


if __name__ == "__main__":
    main()
