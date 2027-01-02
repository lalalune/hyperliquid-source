"""Exercise single faults inside a disposable copy of the patched crate only."""
from pathlib import Path
import subprocess
import tempfile
import shutil


# Kept under the source copy so relative dependencies remain unchanged.
parent = Path("src")
with tempfile.TemporaryDirectory(dir=parent) as root:
    root = Path(root)
    for entry in ("Cargo.toml", "Cargo.lock"):
        shutil.copyfile(parent / "info-api" / entry, root / entry)
    for tree in ("src", "tests"):
        shutil.copytree(parent / "info-api" / tree, root / tree)
    src = root / "src/handler.rs"
    clean = src.read_text()
    cmd = [
        "cargo", "test", "--manifest-path", str(root / "Cargo.toml"), "--release",
        "--offline", "--locked", "--test", "handler_and_variants", "--", "--exact",
        "approved_builders_reads_only_the_requested_owner_in_key_order",
    ]
    ordered = ".range((user, [0; 20])..=(user, [u8::MAX; 20]))"
    for label, old, new in (
        ("leak", ordered, ".iter()"),
        ("reverse", ordered, ordered + ".rev()"),
        ("upper", '"{b:02x}"', '"{b:02X}"'),
        ("drop_max", ordered, ordered.replace("..=", "..")),
        ("restored", ordered, ordered),
    ):
        if not (clean.count(old) == 1):
            raise AssertionError()
        src.write_text(clean.replace(old, new))
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        print(label, "exit", p.returncode)
        for line in p.stdout.splitlines():
            if "left:" in line or "right:" in line or "test result:" in line:
                print(line)
        if label == "restored":
            if not (p.returncode == 0 and "1 passed" in p.stdout):
                raise AssertionError(p.stdout)
        else:
            if not (p.returncode == 101 and "1 failed" in p.stdout and "assertion" in p.stdout):
                raise AssertionError(p.stdout)
