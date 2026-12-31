#!/usr/bin/env python3
"""RE-010 #3924. Arm 20 vote_global and arm 24 validator_l1_update_reference_oracle handlers (6 copies) rebuilt and placed."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
SPEC = importlib.util.spec_from_file_location(
    "dispatch_switches_115", HERE.parent / "RE-010-node115-dispatch-switches/verify.py")
d = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(d)
require = d.require

GROUPS = {
    "vote_global": dict(arm=20, size=169, callees=("ballot", "vote"), copies=(
        dict(start=0x29492f0, callees=(0x2936420, 0x2bf00f0), caller=0x2bdc372, router="direct 0x2bdbaa0"),
        dict(start=0x543aed0, callees=(0x542ddb0, 0x54cd440), caller=0x55fa26e, router="timed 0x55f99b0"),
        dict(start=0x543ae20, callees=(0x542ddb0, 0x54ccef0), caller=0x55fb33e, router="timed 0x55faa80"))),
    "validator_l1_update_reference_oracle": dict(arm=24, size=208, callees=("update",), copies=(
        dict(start=0x273fdb0, callees=(0x2bf1e90,), caller=0x2bdc187, router="direct 0x2bdbaa0"),
        dict(start=0x534bc90, callees=(0x54ce5a0,), caller=0x55fa083, router="timed 0x55f99b0"),
        dict(start=0x534bd60, callees=(0x54cd990,), caller=0x55fb153, router="timed 0x55faa80"))),
}
FLAGS = ["-Copt-level=3", "-Coverflow-checks=yes", "--edition", "2021",
         "-Ccodegen-units=16", "-Clto=thin"]


def build():
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        cmd = ["rustc", "+1.95.0", *FLAGS, "--crate-type=bin", "--crate-name=rw",
               "--emit=obj", "--out-dir", temp, "-Csave-temps", "-Awarnings", str(HERE / "main.rs")]
        subprocess.run(cmd, check=True, cwd=ROOT)
        found = {}
        for path in sorted(Path(temp).glob("*.o")):
            obj = d.Object(path.read_bytes())
            for name, index, value, size in obj.functions:
                text = ".text." + name
                for fn in GROUPS:
                    if re.match(r"^_ZN2rw%d%s17h[0-9a-f]{16}E$" % (len(fn), fn), name) and text in obj.data:
                        body = obj.data[text]
                        require(value == 0 and size == len(body) and fn not in found, "function extent")
                        rel = [dict(offset=o, kind=k, symbol=s, addend=a) for o, k, s, a in obj.relocations(text)]
                        found[fn] = (name, body, rel)
        require(sorted(found) == sorted(GROUPS), "all handler bodies")
        return found


def place(body, rel, start, callees, names):
    require(len(rel) == len(names) == len(callees), "relocation count")
    out = bytearray(body)
    for r, va, fn in zip(rel, callees, names):
        off = r["offset"]
        pattern = r"%d%s17h[0-9a-f]{16}E$" % (len(fn), fn)
        require(r["kind"] in (2, 4) and r["addend"] == -4 and re.search(pattern, r["symbol"]), "call to " + fn)
        require(body[off - 1] == 0xe8 and body[off:off + 4] == bytes(4), "call field")
        out[off:off + 4] = struct.pack("<i", va + r["addend"] - (start + off))
    return bytes(out)


def target(start, size, image=None):
    image = image or d.read_target(d.NODE.read_bytes())
    require(image.exact_fde(start) == (start, start + size), "native FDE extent")
    pos = image.offset(start)
    return bytes(image.blob[pos:pos + size])


def caller_reaches(image, caller, start):
    pos = image.offset(caller)
    require(image.blob[pos] == 0xe8, "caller is a direct call")
    return caller + 5 + struct.unpack_from("<i", image.blob, pos + 1)[0] == start


def run():
    image = d.read_target(d.NODE.read_bytes())
    first = build()
    require(build() == first, "repeat build differs")
    groups, placed = {}, {}
    for fn, g in GROUPS.items():
        name, body, rel = first[fn]
        require(len(body) == g["size"], "size")
        copies = []
        for c in g["copies"]:
            native = target(c["start"], g["size"], image)
            here = place(body, rel, c["start"], c["callees"], g["callees"])
            require(here == native, "placed body differs at %#x" % c["start"])
            require(caller_reaches(image, c["caller"], c["start"]), "router call")
            flips = 0
            for i in range(g["size"]):
                for bit in range(8):
                    bad = bytearray(here)
                    bad[i] ^= 1 << bit
                    require(bytes(bad) != native, "mutation must fail")
                    flips += 1
            copies.append(dict(start=hex(c["start"]), end=hex(c["start"] + g["size"]), sha256=d.digest(native),
                               callees=[hex(x) for x in c["callees"]], router_call=hex(c["caller"]), router=c["router"],
                               raw_equal_unplaced=sum(p == q for p, q in zip(body, native)),
                               placed_equal=True, bit_flips_rejected=flips))
            placed[c["start"]] = here
        groups[fn] = dict(arm=g["arm"], size=g["size"], copies=copies,
                          rebuilt=dict(symbol=name, sha256=d.digest(body), relocations=rel))
    return dict(groups=groups, flags=FLAGS, main_rs_sha256=d.digest((HERE / "main.rs").read_bytes()),
                rustc=subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()), placed


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args(argv)
    record, placed = run()
    text = json.dumps(record, indent=1, sort_keys=True) + "\n"
    if args.write:
        (HERE / "records.json").write_text(text)
        for start, code in placed.items():
            (HERE / ("%x.hex" % start)).write_text(code.hex() + "\n")
    else:
        require((HERE / "records.json").read_text() == text, "records.json is stale")
        for start, code in placed.items():
            require(bytes.fromhex((HERE / ("%x.hex" % start)).read_text()) == code, "hex is stale")
    print(json.dumps({fn: [(c["start"], c["raw_equal_unplaced"]) for c in g["copies"]]
                      for fn, g in record["groups"].items()}, sort_keys=True))


if __name__ == "__main__":
    main()
