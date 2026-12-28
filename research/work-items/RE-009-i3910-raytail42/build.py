"""Offline Rust models. Extract selected functions, not linked node instructions."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from witness import HERE, encode, require, sha, u

PACKETS = Path("research/work-items").resolve()
BASE = PACKETS / "RE-009-node115-abci-field-loops"
SOURCE = PACKETS / "RE-002-node115-elf-root-groups/groups.rs"
ABCI = "RE-009-node115-abci-"
RUST = ["rustc", "+1.95.0", "--edition=2024", "-Coverflow-checks=true", "-Aunexpected_cfgs"]


def build(where, name, flags, wanted):
    subprocess.run([*RUST, "-O", "--emit=obj", *flags, name + ".rs"], cwd=where, check=True)
    out = []
    for p in sorted(where.glob(name+"*.o")):
        obj = u.Object(p.read_bytes())
        for names, sec, start, size in obj.functions():
            selected = sorted(n for n in names if n in wanted or
                              ("group" in wanted and ("5group17h" in n or "5groupK" in n)))
            if not selected:
                continue
            fields = [[k-start, kind, add] for k, (kind, _, add) in sorted(obj.relocations(sec).items())
                      if start <= k < start + size]
            code = obj.body(sec, start, size)[0]
            frame = obj.frame(sec, start)
            out.append(dict(function=selected, length=size, code=code.hex(),
                            fields=fields, frame=json.loads(json.dumps(frame, default=bytes.hex))))
    require(out, f"no object functions for {name}")
    for r in out:
        print(r["function"][0], r["length"], sha(bytes.fromhex(r["code"])), len(r["fields"]))
    return out


def collect(work):
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    require("host: x86_64-unknown-linux-gnu" in version and "59807616" in version, "compiler")
    print(version)
    out = {}
    shared = SOURCE.read_text(encoding="utf-8")
    loop = shared[:shared.index("#[inline(never)]")] + (BASE / "group.rs").read_text(encoding="utf-8")
    loop += shared[shared.index("#[cfg(not(test))]\nfn main()"):]
    for small in (True, False):
        mode = "small" if small else "large"
        d = work / mode
        d.mkdir()
        (d / "groups.rs").write_text(shared, encoding="utf-8")
        (d / "twins.rs").write_bytes((HERE / "twins.rs").read_bytes())
        cfg = ["--cfg=small_payload"] if small else []
        subprocess.run([*RUST, "--test", "-O", *cfg, "twins.rs"], cwd=d, check=True)
        subprocess.run(["./twins", "--test-threads=1"], cwd=d, check=True)
        out["pair-" + mode] = build(d, "twins", [*cfg, "-Clto=thin", "-Ccodegen-units=16",
                                                 "-Cllvm-args=-threads=2"], {"first", "second", "group"})
        if small:
            bad = work / "control"
            bad.mkdir()
            (bad / "groups.rs").write_text(shared, encoding="utf-8")
            (bad / "twins.rs").write_bytes((HERE / "twins.rs").read_bytes())
            out["pair-moved"] = build(bad, "twins", [*cfg, "--cfg=tag_first", "-Clto=thin",
                                                      "-Ccodegen-units=16", "-Cllvm-args=-threads=2"],
                                      {"first", "second", "group"})
        (d / "groups.rs").write_text(loop, encoding="utf-8")
        (d / "fixed.rs").write_bytes((BASE / "fixed.rs").read_bytes())
        tuning = cfg or ["-Cllvm-args=-inline-threshold=50"]
        out["loop-" + mode] = build(d, "fixed", [*tuning, "-Ccodegen-units=1", "--crate-type=lib"], {"wide"})
    d = work / "other"
    d.mkdir()
    (d / "groups.rs").write_text(shared.replace("#[inline(never)]", ""), encoding="utf-8")
    (d / "entry.rs").write_bytes((PACKETS / (ABCI+"record-projection/record.rs")).read_bytes())
    out["project"] = build(d, "entry", ["--cfg=small_payload", "-Ccodegen-units=8", "-Clto=thin",
                                         "-Cllvm-args=-threads=2"], {"project"})
    stream = (PACKETS / (ABCI+"stream-visitor/stream.rs")).read_text(encoding="utf-8")
    (d / "fixed.rs").write_text(stream.replace("../RE-002-node115-elf-root-groups/groups.rs", str(SOURCE)), encoding="utf-8")
    out["stream"] = build(d, "fixed", ["-Ccodegen-units=3", "-Clto=thin", "-Cllvm-args=-threads=2",
                                        "--crate-name=fixed"], {"stream"})
    return encode(out)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("out", type=Path)
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        data = collect(Path(tmp))
    with args.out.open("xb") as f:
        f.write(data)
    print(sha(data), args.out.name)
