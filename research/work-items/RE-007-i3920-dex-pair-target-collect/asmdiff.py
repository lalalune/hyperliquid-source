"""Instruction diff of the stored set_pair bodies against node #115 (operands and branch targets masked)."""
import difflib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BIN = ROOT / "artifacts/node/115/hl-node"


def lines(data):
    with tempfile.NamedTemporaryFile(suffix=".bin") as f:
        f.write(data)
        f.flush()
        out = subprocess.run(["objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel", "--no-show-raw-insn", f.name],
                             capture_output=True, text=True, check=True).stdout
    rows = []
    for line in out.splitlines():
        m = re.match(r"^\s+[0-9a-f]+:\s+(.*)$", line)
        if m:
            s = re.sub(r"\s*#.*$", "", m.group(1))
            s = re.sub(r"0x[0-9a-f]+", "X", re.sub(r" +", " ", s)).strip()
            rows.append(re.sub(r"^(j[a-z]+|call) [0-9a-f]+$", r"\1 T", s))
    return rows


def main(starts):
    d = json.loads((HERE / "census.json").read_text())
    pool, raw = (HERE / "bodies.bin").read_bytes(), BIN.read_bytes()
    import importlib.util
    spec = importlib.util.spec_from_file_location("c", ROOT / "research/work-items/RE-008-alt-state-decoders/census.py")
    c = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(c)
    t = c.Target()
    for w in d["windows"]:
        if w["start"] not in starts:
            continue
        n = w["end"] - w["start"]
        a, b = lines(pool[w["offset"]:w["offset"] + n]), lines(t.read(w["start"], n))
        diff = [x for x in difflib.unified_diff(a, b, "rebuild", "node115", lineterm="", n=0) if not x.startswith(("---", "+++"))]
        print(hex(w["start"]), len(a), "instructions rebuild", len(b), "node", sum(x[:1] in "+-" for x in diff), "differing lines")
        print("\n".join(diff))


if __name__ == "__main__":
    main([int(x, 16) for x in sys.argv[1:]] or [0x2bf2a60, 0x54cf1b0])
