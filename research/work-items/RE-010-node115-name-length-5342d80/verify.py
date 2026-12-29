#!/usr/bin/env python3
"""RE-010 #3924. Router-2 name length handler 0x5342d80 (173 B) rebuilt and placed (GOT call)."""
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

SIZE = 173
SLOT_DISP_FROM = 0x5342dc7
COPIES = (
    dict(start=0x5342d80, caller=0x55fb1ad, router="timed 0x55faa80"),
)
FLAGS = ["-Copt-level=3", "-Coverflow-checks=yes", "--edition", "2021",
         "-Ccodegen-units=16", "-Clto=thin"]
SYMBOL = re.compile(r"^_ZN\d+\w+?19name_length_handler17h[0-9a-f]{16}E$")
CALLEE = re.compile(r"_ZN3ext8set_name17h[0-9a-f]{16}E$")


def build(extra=(), source=None):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "--crate-type=rlib", "--crate-name=ext",
                        "--out-dir", temp, "-Awarnings", str(HERE / "ext.rs")], check=True, cwd=ROOT)
        cmd = ["rustc", "+1.95.0", *FLAGS, *extra, "--extern", "ext=" + temp + "/libext.rlib", "--crate-type=bin", "--crate-name=nl",
               "--emit=obj", "--out-dir", temp, "-Csave-temps", "-Awarnings", str(source or HERE / "main.rs")]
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
        require(len(found) == 1, "one name_length_handler body")
        return found[0]


def got_slot(image, start):
    pos = image.offset(SLOT_DISP_FROM - 6)
    require(image.blob[pos:pos + 2] == bytes([0xff, 0x15]), "native indirect call")
    slot = SLOT_DISP_FROM + struct.unpack_from("<i", image.blob, pos + 2)[0]
    return slot, image.relative()[slot]


def place(body, rel, start, slot):
    require(len(rel) == 1, "one relocation")
    r = rel[0]
    off = r["offset"]
    require(r["kind"] in (9, 41) and r["addend"] == -4 and CALLEE.search(r["symbol"]), "GOT call to set_name")
    require(body[off - 2:off] == bytes([0xff, 0x15]) and body[off:off + 4] == bytes(4), "call field")
    return body[:off] + struct.pack("<i", slot + r["addend"] - (start + off)) + body[off + 4:]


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
        slot, callee = got_slot(image, c["start"])
        here = place(body, rel, c["start"], slot)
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
                           got_slot=hex(slot), got_slot_function=hex(callee), callee_fde=[hex(x) for x in image.exact_fde(callee)], router_call=hex(c["caller"]), router=c["router"],
                           raw_equal_unplaced=sum(p == q for p, q in zip(body, native)),
                           placed_equal=True, bit_flips_rejected=flips))
        placed[c["start"]] = here
        prefix = native[:min(r["offset"] for r in rel) - 1]
        copies[-1]["call_free_prefix_len"] = len(prefix)
        copies[-1]["call_free_prefix_hits_in_image"] = bytes(image.blob).count(prefix)
    return dict(
        size=SIZE, copies=copies,
        rebuilt=dict(symbol=name, size=len(body), sha256=d.digest(body), relocations=rel),
        flags=FLAGS, main_rs_sha256=d.digest((HERE / "main.rs").read_bytes()), ext_rs_sha256=d.digest((HERE / "ext.rs").read_bytes()),
        rustc=subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
    ), placed


NEGATIVE = ("a.name.len().min(101) == 101", "a.name.len() > 100")


def negative():
    image = d.read_target(d.NODE.read_bytes())
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        src = Path(temp) / "main.rs"
        text = (HERE / "main.rs").read_text(encoding="utf-8")
        require(text.count(NEGATIVE[0]) == 1, "negative anchor")
        src.write_text(text.replace(*NEGATIVE), encoding="utf-8")
        name, body, rel = build(source=src)
    c = COPIES[0]
    native = target(c["start"], image)
    if len(body) != len(native):
        return dict(variant=NEGATIVE[1], size=len(body), placed_equal=False)
    here = place(body, rel, c["start"], got_slot(image, c["start"])[0])
    return dict(variant=NEGATIVE[1], size=len(body), placed_equal=here == native,
                differing_bytes=sum(p != q for p, q in zip(here, native)))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--negative", action="store_true")
    args = ap.parse_args(argv)
    if args.negative:
        print(json.dumps(negative()))
        return
    record, placed = run()
    text = json.dumps(record, indent=1) + "\n"
    if args.write:
        (HERE / "records.json").write_text(text, encoding="utf-8")
        for start, code in placed.items():
            (HERE / ("%x.hex" % start)).write_text(code.hex() + "\n", encoding="utf-8")
    else:
        require((HERE / "records.json").read_text(encoding="utf-8") == text, "records.json is stale")
        for start, code in placed.items():
            require(bytes.fromhex((HERE / ("%x.hex" % start)).read_text(encoding="utf-8")) == code, "hex is stale")
    print(json.dumps(dict(placed_equal=[c["start"] for c in record["copies"]],
                          raw_equal_unplaced=[c["raw_equal_unplaced"] for c in record["copies"]])))


if __name__ == "__main__":
    main()
