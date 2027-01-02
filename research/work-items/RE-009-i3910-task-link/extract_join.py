"""RE-009 #3910. Extract the modeled JoinHandle's post-ThinLTO object before linking."""
import argparse
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, "research/work-items/RE-009-i3910-point-placement")
from objects import selected, require, canonical

HERE = Path(__file__).resolve().parent
PROBE = Path("research/work-items/RE-009-i3912-block-read-join-poll")


def label(s):
    return re.sub(r"\.llvm\.\d+$", "", canonical(s.removeprefix(".text.")))


def collect(directory):
    obj = selected(sorted(directory.glob("probe.probe.*rcgu.o")), "10JoinHandle", 354)
    require("5Block" in obj["symbol"] and "4poll" in obj["symbol"], "wrong probe")
    require(bytes.fromhex(obj["body"]) == (PROBE/"bodies.bin").read_bytes()[:354], "prior Rust body")
    fields = obj["fields"]
    for r in fields:
        r[1] = label(r[1])
    prior, = (r for r in json.loads((PROBE/"records.json").read_text())["records"]
              if r["start"] == 0x2e4b3d0)
    require(fields == [[r["offset"], label(r["symbol"]), r["kind"], r["addend"]]
                       for r in prior["relocations"]], "prior compiler symbols")
    require(obj["fde"][32:] == prior["object_cfa"], "prior CFI")
    return obj


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("directory", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    output = json.dumps(collect(args.directory), indent=2) + "\n"
    path = HERE/"join-object.json"
    if args.write:
        path.write_text(output)
    require(path.read_text() == output, "object drift")
    print("PASS raw JoinHandle poll, 354 bytes, 13 compiler references, CFI and fresh LSDA")
