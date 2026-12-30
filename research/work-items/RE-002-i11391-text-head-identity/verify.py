#!/usr/bin/env python3
"""Check the identity of the nine #115 functions after the CRT entry block (#11391).

The range 0x14193f0..0x141a018 starts at the end of the registered CRT entry block and
holds nine complete .eh_frame FDEs separated only by int3 (0xcc) padding. Each FDE must
be exactly one registered byte window of the `abci` component whose evidence is one of the
two packets that identify it. A corruption control moves one window end by one byte.

    python3 verify.py
"""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry, require  # noqa: E402

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x14193F0, 0x141A018
CONSTRUCTORS = "research/work-items/RE-001-node115-abci-leaf-constructors/census.json"
WRITERS = "research/work-items/RE-009-node115-abci-low-root-writers/records.json"
EXPECTED = {  # FDE start: (end, evidence)
    0x14193F0: (0x1419618, CONSTRUCTORS), 0x1419620: (0x14196CB, WRITERS),
    0x14196D0: (0x14198F8, CONSTRUCTORS), 0x1419900: (0x14199AC, WRITERS),
    0x14199B0: (0x1419A59, WRITERS), 0x1419A60: (0x1419C88, CONSTRUCTORS),
    0x1419C90: (0x1419D36, WRITERS), 0x1419D40: (0x1419DEB, WRITERS),
    0x1419DF0: (0x141A018, CONSTRUCTORS),
}


def check(windows, frames, data, shift):
    fdes = {a: b for a, b in frames.items() if START <= a < END}
    require(fdes == {a: e for a, (e, _) in EXPECTED.items()}, "FDE extents in range")
    prev = START
    for a in sorted(fdes):
        require(set(data[prev + shift:a + shift]) <= {0xCC}, f"padding before {a:#x}")
        prev = fdes[a]
    require(prev == END, "range end")
    rows = [w for w in windows if w["start"] < END and w["end"] > START]
    require(len(rows) == len(EXPECTED), "one registered window per FDE")
    for w in rows:
        end, evidence = EXPECTED.get(w["start"], (None, None))
        require(w["end"] == end, f"window {w['start']:#x} extent")
        require(w["component"] == "abci" and w["evidence"] == evidence, f"window {w['start']:#x} owner")


def main():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha256(data).hexdigest() == NODE, "target digest")
    helper = runpy.run_path(str(ROOT / "research/work-items/RE-002-i3929-serde-content-visitor-census/census.py"))
    text, _, _, frames = helper["load_node115_elf"](data)
    shift = text["offset"] - text["address"]
    windows = []
    for w in load_registry(ROOT)["windows"]:
        s, e = (int(str(w[k]), 0) if not isinstance(w[k], int) else w[k] for k in ("start", "end"))
        windows.append({"start": s, "end": e, "component": w.get("component"), "evidence": w.get("evidence")})
    check(windows, frames, data, shift)
    bad = [dict(w) for w in windows]
    next(w for w in bad if w["start"] == 0x1419620)["end"] += 1
    try:
        check(bad, frames, data, shift)
    except ValueError:
        pass
    else:
        raise SystemExit("FAILED: corrupted window end was accepted")
    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'verify.py']
    for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        require(sha256((HERE / name).read_bytes()).hexdigest() == digest, f"manifest {name}")
    print(json.dumps({f"{a:#x}": [f"{e:#x}", e - a, ev.split("/")[2]] for a, (e, ev) in EXPECTED.items()}, indent=1))
    print("verify OK: 9 FDEs, 9 registered abci windows, int3 padding only, control rejected")


if __name__ == "__main__":
    main()
