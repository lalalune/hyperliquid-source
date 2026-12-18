"""Undo one source or build choice at a time and measure the write poll again.

controls.py TARGET_DIR [NAME...]. Each entry of controls.json names the driver
features and the text edits. Works in a scratch copy under work/ at the same
directory depth, so relative crate paths still resolve.
"""
import json
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def main():
    target = pathlib.Path(sys.argv[1]).resolve()
    table = json.loads((HERE / "controls.json").read_text())
    work = ROOT / "work/write-poll-controls" / HERE.name
    for name in sys.argv[2:] or list(table):
        entry = table[name]
        shutil.rmtree(work, ignore_errors=True)
        shutil.copytree(HERE, work, ignore=shutil.ignore_patterns("target", "__pycache__"))
        for file, old, new in entry["edits"]:
            text = (work / file).read_text()
            if old not in text:
                raise SystemExit(f"{name}: text to replace is missing from {file}")
            (work / file).write_text(text.replace(old, new))
        cmd = ["sh", str(work / "build.sh"), str(target), "--features", entry["features"]]
        done = subprocess.run(cmd, capture_output=True, text=True)
        if done.returncode:
            print(name, "| build failed |", [l for l in done.stderr.splitlines() if l.startswith("error")][:1])
            continue
        code = "import pathlib,sys,check;r=check.compare(pathlib.Path(sys.argv[1]),'write');print(*r.values())"
        done = subprocess.run([sys.executable, "-c", code, str(target)], cwd=HERE, capture_output=True, text=True)
        print(name, "|", (done.stdout or done.stderr).strip().splitlines()[-1], flush=True)
    shutil.rmtree(work.parent, ignore_errors=True)


if __name__ == "__main__":
    main()
