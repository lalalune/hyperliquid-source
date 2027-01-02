"""Check whether independent raw-reader fixtures reject single layout faults."""
from pathlib import Path
import shutil
import subprocess
import tempfile

src = Path("src/info-api")
with tempfile.TemporaryDirectory(dir="src") as copy:
    tmp = Path(copy)
    for entry in ("Cargo.lock", "Cargo.toml"):
        shutil.copy(src / entry, tmp)
    for entry in ("src", "tests"):
        shutil.copytree(src / entry, tmp / entry)
    file = tmp / "src/position/builder_approvals.rs"
    original = file.read_text()
    cmd = ["cargo", "test", "--release", "--locked", "--offline", "--manifest-path",
           str(tmp / "Cargo.toml"), "--test", "approval_comparison", "--",
           "--exact", "decoded_reader_queries", "--nocapture"]
    for tag, before, after in (
        ("owner_offset", "probe::<256, 232>", "probe::<256, 231>"),
        ("skip_wrap", "after.iter().chain(before)", "after.iter()"),
        ("compact_value", "word(row, 24)", "word(row, 16)"),
        ("tree_value", "word(node, 8 + i * 8)", "word(node, i * 8)"),
        ("restored", "word(row, 24)", "word(row, 24)"),
    ):
        if not (original.count(before) == 1):
            raise AssertionError()
        file.write_text(original.replace(before, after))
        p = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        print(tag, "exit", p.returncode)
        for line in p.stdout.splitlines():
            if any(s in line for s in ("left:", "right:", "Err(", "test result:", "pages=")):
                print(line)
        if tag == "restored":
            if not (p.returncode == 0 and "byte_matches=266" in p.stdout):
                raise AssertionError(p.stdout)
        else:
            if not (p.returncode == 101 and "test decoded_reader_queries ... FAILED" in p.stdout):
                raise AssertionError(p.stdout)
