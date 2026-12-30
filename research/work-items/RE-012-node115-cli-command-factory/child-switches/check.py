import json
from pathlib import Path
import subprocess as sp
import sys
import tempfile

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "validator-reason"))
from check import img, bounds, span, rel, fde


def run(cases):
    lib = Path(sys.argv[1]) / "debug"
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "probe"
        sp.run(["rustc", "--edition=2024", here / "probe.rs", "-L", lib / "deps",
                "--extern", f"hl_node={lib}/libhl_node.rlib", "-o", exe], check=True)
        out = sp.check_output([exe], input="".join(a+"\n" for a in cases), text=True)
    misses = 0
    for (argv, expected), actual in zip(cases.items(), out.splitlines(), strict=True):
        print(argv, "=>", repr(actual))
        misses += (actual != expected if expected is not None else not actual.startswith("error "))
    print(len(cases), "cases", misses, "mismatches")
    assert not misses


args = json.loads((here.parent / "records.json").read_text(encoding="utf-8"))["arguments"]
base = {
    "delegate": "--validator="+"01"*20+" --wei=1",
    "compute-l4-snapshots": "--abci-state-fln=a --out-fln=b",
    "change-validator-profile": "--abci-state-fln=a",
}

if __name__ == "__main__":
    for start in (0x564e1a0, 0x1638840, 0x1630c90, 0x162cee0):
        fde(start)
    mask = span(0x1638d2d, 0x1638d35)
    assert mask.hex() == "a8200f8594010000"
    assert span(0x16318c5, 0x16318c9)[-1] == 61
    assert span(0x1631b16, 0x1631b4c)[4] == 61
    span(0x1631d21, 0x1631d99)
    span(0x1631df5, 0x1631e47)
    assert img.relative[rel(0x1631e47, b"\xff\x15")] == 0x162cee0
    span(0x162cee0, 0x162cf3b)
    cases = {}
    for a in args:
        if a["rawFlags"] != "0x404":
            continue
        call = int(a["registration"], 16)
        assert img.relative[rel(call, b"\xff\x15")] == 0x1638840
        start = call - (90 if a["argument"] in ("include-users", "unjailed") else 93)
        ptr = rel(start, b"\x48\x8d\x05")
        body = span(start, call)
        n = int.from_bytes(body[23:27], "little")
        name = span(ptr, ptr+n).decode()
        assert name == a["argument"] and int.from_bytes(body[78:82], "little") == n
        flags = int.from_bytes(body[58:62], "little")
        assert flags == 0x404 and not flags & mask[1] and (flags ^ 32) & mask[1]
        cmd = a["command"]
        prefix = f"--chain=Testnet {cmd} {base[cmd]} --{name}"
        for suffix in ("", "=", "=false", "=0", "=true", "==", "=--help"):
            cases[prefix+suffix] = name
        cases[prefix+" false"] = cases[prefix+"x=false"] = None
    assert len(cases) == 36
    run(cases)
