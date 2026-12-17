#!/usr/bin/env python3
"""Rebuild the constructor with alternative acquire-observer builder chains.

Run from the checkout root: variants.py SCRATCH_DIR [NAME...]. Each variant in
variants.json replaces the landed builder call in a scratch copy of this
packet; the copy keeps the research/work-items depth so relative paths resolve.
"""
import json
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LANDED = ".with_secondary(ACQUIRE_ALERT).alerting_on()"


def run(command):
    done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=ROOT)
    return done.returncode, done.stdout


def main():
    scratch = ROOT / "work" / "ctor-variants"
    target = pathlib.Path(sys.argv[1]).resolve()
    table = json.loads((HERE / "variants.json").read_text())
    work = scratch / HERE.name
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(HERE, work, ignore=shutil.ignore_patterns("target", "__pycache__"))
    for needed in ("RE-012-node115-tcp-stream-polls",):
        shutil.rmtree(scratch / needed, ignore_errors=True)
        shutil.copytree(HERE.parent / needed, scratch / needed, ignore=shutil.ignore_patterns("target", "__pycache__"))
    source = work / "net-utils/src/ip_semaphore.rs"
    text = source.read_text()
    if text.count(LANDED) != 1:
        raise SystemExit("landed builder call not found once")
    for name in sys.argv[2:] or list(table):
        source.write_text(text.replace(LANDED, table[name]))
        code, out = run(["sh", str(work / "build.sh"), str(target)])
        if code:
            print(name, "| build failed |", out.strip().splitlines()[-1])
            continue
        code, out = run([sys.executable, str(work / "check.py"), str(target)])
        lines = out.strip().splitlines()
        print(name, "|", lines[0] if code == 0 else "checker rejects: " + lines[-1], flush=True)


if __name__ == "__main__":
    main()
