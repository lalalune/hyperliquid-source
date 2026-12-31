#!/usr/bin/env python3
"""RE-010 #3924. Arm 66 reserve_request_weight handlers (3 x 153 B) rebuilt and placed."""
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

SIZE = 153
COPIES = (
    dict(start=0x285e2d0, callee=0x2c69b70, caller=0x2bdbcac, router="direct 0x2bdbaa0"),
    dict(start=0x58c2300, callee=0x55f5cc0, caller=0x55f9ba8, router="timed 0x55f99b0"),
    dict(start=0x58c23a0, callee=0x55f5af0, caller=0x55fac78, router="timed 0x55faa80"),
)
FLAGS = ["-Copt-level=3", "-Coverflow-checks=yes", "--edition", "2021",
         "-Ccodegen-units=16", "-Clto=thin"]
SYMBOL = re.compile(r"^_ZN\d+\w+?22reserve_request_weight17h[0-9a-f]{16}E$")
CALLEE = re.compile(r"7reserve17h[0-9a-f]{16}E$")


def build(extra=()):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        cmd = ["rustc", "+1.95.0", *FLAGS, *extra, "--crate-type=bin", "--crate-name=rw",
               "--emit=obj", "--out-dir", temp, "-Csave-temps", "-Awarnings", str(HERE / "main.rs")]
        subprocess.run(cmd, check=True, cwd=ROOT)
        found = []
        for path in sorted(Path(temp).glob("*.o")):
            obj = d.Object(path.read_bytes())
            for name, index, value, size in obj.functions:
                text = ".text." + name
                if SYMBOL.match(name) and text in obj.data:
                    body = obj.data[text]
                    require(value == 0 and size == len(body), "function extent")
                    rel = [dict(offset=o, kind=k, symbol=s, addend=a) for o, k, s, a in obj.relocations(text)]
                    found.append((name, body, rel))
        require(len(found) == 1, "one reserve_request_weight body")
        return found[0]


def place(body, rel, start, callee):
    require(len(rel) == 1, "one relocation")
    r = rel[0]
    off = r["offset"]
    require(r["kind"] in (2, 4) and r["addend"] == -4 and CALLEE.search(r["symbol"]), "call to reserve")
    require(body[off - 1] == 0xe8 and body[off:off + 4] == bytes(4), "call field")
    return body[:off] + struct.pack("<i", callee + r["addend"] - (start + off)) + body[off + 4:]


def target(start, image=None):
    image = image or d.read_target(d.NODE.read_bytes())
    require(image.exact_fde(start) == (start, start + SIZE), "native FDE extent")
    pos = image.offset(start)
    return bytes(image.blob[pos:pos + SIZE])


def caller_reaches(image, caller, start):
    pos = image.offset(caller)
    require(image.blob[pos] == 0xe8, "caller is a direct call")
    return caller + 5 + struct.unpack_from("<i", image.blob, pos + 1)[0] == start


def run():
    image = d.read_target(d.NODE.read_bytes())
    name, body, rel = build()
    require(build()[1:] == (body, rel), "repeat build differs")
    copies, placed = [], {}
    for c in COPIES:
        native = target(c["start"], image)
        here = place(body, rel, c["start"], c["callee"])
        require(here == native, "placed body differs at %#x" % c["start"])
        require(caller_reaches(image, c["caller"], c["start"]), "router call")
        flips = 0
        for i in range(SIZE):
            for bit in range(8):
                bad = bytearray(here)
                bad[i] ^= 1 << bit
                require(bytes(bad) != native, "mutation must fail")
                flips += 1
        copies.append(dict(start=hex(c["start"]), end=hex(c["start"] + SIZE), sha256=d.digest(native),
                           callee=hex(c["callee"]), router_call=hex(c["caller"]), router=c["router"],
                           raw_equal_unplaced=sum(p == q for p, q in zip(body, native)),
                           placed_equal=True, bit_flips_rejected=flips))
        placed[c["start"]] = here
    return dict(
        size=SIZE, copies=copies,
        rebuilt=dict(symbol=name, size=len(body), sha256=d.digest(body), relocations=rel),
        flags=FLAGS, main_rs_sha256=d.digest((HERE / "main.rs").read_bytes()),
        rustc=subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
    ), placed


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
    print(json.dumps(dict(placed_equal=[c["start"] for c in record["copies"]],
                          raw_equal_unplaced=[c["raw_equal_unplaced"] for c in record["copies"]]), sort_keys=True))


if __name__ == "__main__":
    main()
