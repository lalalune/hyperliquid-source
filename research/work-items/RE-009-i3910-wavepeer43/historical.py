"""Replay the sealed forecasts against the tracker source from their build."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-009-i3910-reserventl44")))
from source import TRACKERS, previous


def run(proposals):
    with tempfile.TemporaryDirectory() as d:
        view = Path(d)
        for name in ("research", "artifacts", "tools"):
            (view / name).symlink_to(Path(name).absolute(), target_is_directory=True)
        for entry in (HERE / "INPUTS.sha256").read_text().splitlines():
            expected, name = entry.split("  ", 1)
            dest = view / name
            if name.startswith("src/"):
                dest.parent.mkdir(parents=True, exist_ok=True)
                data = Path(name).read_bytes()
                dest.write_bytes(previous(name, data) if name == TRACKERS else data)
            if hashlib.sha256(dest.read_bytes()).hexdigest() != expected:
                raise ValueError("historical input changed: " + name)
        command = [sys.executable, "-B", str(HERE / "verify.py")]
        if proposals:
            command += ["--proposals", str(proposals.absolute())]
        subprocess.run(command, cwd=view, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--proposals", type=Path)
    run(parser.parse_args().proposals)
