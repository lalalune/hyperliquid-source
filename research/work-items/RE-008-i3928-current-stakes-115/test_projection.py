"""Offline behavior checks for the reconstruction, with a stubbed profile lookup and active weights."""
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def test_current_stakes():
    work = HERE.parents[2] / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        binary = Path(tmp) / "tests"
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--test", "probe.rs",
                        "-Copt-level=3", "-Coverflow-checks=yes", "-o", binary], cwd=HERE, check=True)
        subprocess.run([binary, "--test-threads=1"], check=True)
