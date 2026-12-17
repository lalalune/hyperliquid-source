"""Undo one source or build choice at a time and measure the poll again.

controls.py TARGET_DIR [NAME...]. Works in a scratch copy under work/ at the
same directory depth, so relative crate paths still resolve. Names starting
with connect_ build the connect roots and measure the connect poll. Each edit
replaces every occurrence of its text.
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
    work = ROOT / "work/rpc-poll-controls" / HERE.name
    for name in sys.argv[2:] or list(table):
        shutil.rmtree(work, ignore_errors=True)
        shutil.copytree(HERE, work, ignore=shutil.ignore_patterns("target", "__pycache__"))
        for file, old, new in table[name]:
            text = (work / file).read_text()
            if old not in text:
                raise SystemExit(f"{name}: text to replace is missing from {file}")
            (work / file).write_text(text.replace(old, new))
        poll = "connect" if name.startswith("connect_") else "frame"
        extra = ["--features", "connect"] if poll == "connect" else []
        done = subprocess.run(["sh", str(work / "build.sh"), str(target), *extra], capture_output=True, text=True)
        if done.returncode:
            print(name, "| build failed |", [l for l in done.stderr.splitlines() if l.startswith("error")][:1])
            continue
        code = "import pathlib,sys,check;r=check.compare(pathlib.Path(sys.argv[1]),sys.argv[2]);print(*r.values())"
        done = subprocess.run([sys.executable, "-c", code, str(target), poll], cwd=HERE, capture_output=True, text=True)
        print(name, "|", (done.stdout or done.stderr).strip().splitlines()[-1], flush=True)
    shutil.rmtree(work.parent, ignore_errors=True)


if __name__ == "__main__":
    main()
