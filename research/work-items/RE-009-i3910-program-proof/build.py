#!/usr/bin/env python3
"""Linux rustc 1.95.0. Link for ThinLTO and inspect saved ET_REL files without running the outputs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from capture import collect, require

HERE = Path(__file__).resolve().parent
WI = Path("research/work-items")
BASE = WI / "RE-009-node115-abci-program-label/probe.rs"
CELLS = WI / "RE-009-i3910-static-data/cells.rs"
SOURCES = [CELLS, BASE, Path("src/node115-base/src/build_mode.rs")]


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def capture(root, label, units, cold, negative=False):
    crate = "probe" if negative else "cells"
    src = BASE if negative else CELLS
    with tempfile.TemporaryDirectory(dir=root / "work") as tmp:
        wd = Path(tmp)
        if negative:
            text = (root / BASE).read_text(encoding="utf-8")
            before = ".map_or_else(String::new, str::to_owned)"
            require(text.count(before) == 1, "unexpected conversion expression")
            (wd / "probe.rs").write_text(text.replace(before, ".map(str::to_owned).unwrap_or_default()"), encoding="utf-8")
        arg = "probe.rs" if negative else str(Path("../..") / src)
        cmd = ["rustc", "+1.95.0", "--edition", "2024", "-Cllvm-args=-import-instr-limit=100",
               "-O", "-Clto=thin", "-Coverflow-checks=yes", "--emit=link", "-Csave-temps",
               "--crate-type=cdylib", f"-Ccodegen-units={units}"]
        if cold:
            cmd += ["-Cllvm-args=-inline-cold-callsite-threshold=100"]
        cmd += [arg]
        print(label, *cmd, flush=True)
        subprocess.run(cmd, cwd=wd, check=True)
        result = collect(wd, crate, units)
        for name in ("callback", "destructor", "current_exe", "cell"):
            if name in result:
                row = result[name]
                raw = bytes.fromhex(row["raw"])
                print(name, len(raw), digest(raw), "FDE", len(row.get("fde", "")) // 2)
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--export", type=Path, help="write compiler captures to a fresh directory")
    args = parser.parse_args()
    # One worker, irrespective of the number of codegen units.
    os.sched_setaffinity(0, {max(os.sched_getaffinity(0))})
    os.environ.update(CARGO_BUILD_JOBS="1", RAYON_NUM_THREADS="1")
    rustc = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require("host: x86_64-unknown-linux-gnu" in rustc and "release: 1.95.0" in rustc, "toolchain")
    print(rustc.strip())
    for name in SOURCES:
        print(digest(name.read_bytes()), name)
    Path("work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp).resolve()
        (root / "work").mkdir()
        for path in SOURCES:
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, root / path)
        good = capture(root, "joint", 8, True)
        require(good == capture(root, "repeat", 8, True), "non-repeating unplaced capture")
        controls = dict(baseline=capture(root, "static-data", 4, False),
                        padding=capture(root, "padding", 4, True),
                        conversion=capture(root, "alternate", 4, False, True))
    if args.export:
        args.export.mkdir(parents=True)
    for name, value in [("compiler.json", good), ("variants.json", controls)]:
        data = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
        if args.export:
            (args.export / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, "compiler capture changed " + name)
        print(digest(data), name)
    print("PASS independent repeat and three competing compiler variants")


if __name__ == "__main__":
    main()
