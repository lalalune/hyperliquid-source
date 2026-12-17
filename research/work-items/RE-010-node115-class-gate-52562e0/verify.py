#!/usr/bin/env python3
"""RE-010 #3924. Router-2 user class gate handler 0x52562e0 (248 B) rebuilt and placed (seven relocation fields)."""
import argparse
import hashlib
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

SIZE = 248
COPIES = (
    dict(start=0x52562e0, caller=0x55fba68, router="timed 0x55faa80"),
)
FLAGS = ["-Copt-level=3", "-Coverflow-checks=yes", "--edition", "2021",
         "-Ccodegen-units=16", "-Clto=thin"]
SYMBOL = re.compile(r"^_ZN\d+\w+?18class_gate_handler17h[0-9a-f]{16}E$")
ANON = r"^\.data\.rel\.ro\.\.Lanon\.[0-9a-f]{32}\.\d+$"
VTABLE = 0x64aa698
LOCATION = 0x64aa6c0
LOCATION_FILE = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs"
LOCATION_LINE_COL = (219, 20)
FIELDS = (
    dict(name="get", pattern=re.compile(r"5Users3get17h[0-9a-f]{16}E"), kinds=(2, 4), opcode=b"\xe8", via="direct", dest=0x4ef4480),
    dict(name="default", pattern=re.compile(r"7DEFAULT17h[0-9a-f]{16}E$"), kinds=(9, 41, 42), opcode=b"\x4c\x8b\x2d", via="got"),
    dict(name="vtable", pattern=re.compile(ANON), kinds=(2,), opcode=b"\x48\x8d\x0d", via="data", dest=VTABLE),
    dict(name="location", pattern=re.compile(ANON), kinds=(2,), opcode=b"\x4c\x8d\x05", via="data", dest=LOCATION),
    dict(name="once_call", pattern=re.compile(r"4once5futex.*4Once4call"), kinds=(9, 41), opcode=b"\xff\x15", via="got"),
    dict(name="from_args", pattern=re.compile(r"5Built9from_args17h[0-9a-f]{16}E"), kinds=(2, 4), opcode=b"\xe8", via="direct", dest=0x5201f30),
    dict(name="finish", pattern=re.compile(r"6finish17h[0-9a-f]{16}E"), kinds=(2, 4), opcode=b"\xe8", via="direct", dest=0x55aca20),
)


def build(extra=(), source=None):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "--crate-type=rlib", "--crate-name=ext",
                        "--out-dir", temp, "-Awarnings", str(HERE / "ext.rs")], check=True, cwd=ROOT)
        cmd = ["rustc", "+1.95.0", *FLAGS, *extra, "--extern", "ext=" + temp + "/libext.rlib", "--crate-type=bin",
               "--crate-name=cg", "--emit=obj", "--out-dir", temp, "-Csave-temps", "-Awarnings",
               str(source or HERE / "main.rs")]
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
                    found.append((name, body, rel, obj))
        require(len(found) == 1, "one class_gate_handler body")
        name, body, rel, obj = found[0]
        data = {}
        for r in rel:
            f = field_of(r, body)
            if f["via"] == "data":
                sec = r["symbol"]
                drel = [(o, k, a) for o, k, s, a in obj.relocations(sec)] if ".rela" + sec in obj.data else []
                data[f["name"]] = dict(bytes=bytes(obj.data[sec]), relocations=drel)
        return name, body, rel, data


def field_of(r, body):
    off = r["offset"]
    hits = [f for f in FIELDS if f["pattern"].search(r["symbol"])
            and body[off - len(f["opcode"]):off] == f["opcode"]]
    require(len(hits) == 1, "relocation field " + r["symbol"])
    return hits[0]


def destinations(image, start, rel, body):
    out = {}
    for r in rel:
        f = field_of(r, body)
        if f["via"] in ("direct", "data"):
            out[f["name"]] = f["dest"]
        else:
            pos = image.offset(start + r["offset"])
            require(bytes(image.blob[pos - len(f["opcode"]):pos]) == f["opcode"], "native GOT access")
            slot = start + r["offset"] + 4 + struct.unpack_from("<i", image.blob, pos)[0]
            require(slot in image.relative(), "GOT slot has a RELATIVE entry")
            out[f["name"]] = slot
    return out


def place(body, rel, start, dest):
    require(len(rel) == len(FIELDS), "seven relocations")
    out = bytearray(body)
    names = []
    for r in rel:
        f = field_of(r, body)
        off = r["offset"]
        require(r["kind"] in f["kinds"] and r["addend"] == -4, "relocation kind " + f["name"])
        require(body[off:off + 4] == bytes(4), "field " + f["name"])
        out[off:off + 4] = struct.pack("<i", dest[f["name"]] + r["addend"] - (start + off))
        names.append(f["name"])
    require(sorted(names) == sorted(f["name"] for f in FIELDS), "each field once")
    return bytes(out)


def native_data(image):
    rel = image.relative()
    pos = image.offset(LOCATION)
    length, line, col = struct.unpack_from("<QII", image.blob, pos + 8)
    fpos = image.offset(rel[LOCATION])
    vpos = image.offset(VTABLE)
    words = struct.unpack_from("<5Q", image.blob, vpos)
    fns = [rel.get(VTABLE + 8 * i) for i in (3, 4)]
    return dict(location=((line, col), bytes(image.blob[fpos:fpos + length])),
                vtable_head=bytes(image.blob[vpos:vpos + 24]), vtable_words=words, vtable_fns=fns)


def check_data(image, data):
    nat = native_data(image)
    require(nat["location"] == (LOCATION_LINE_COL, LOCATION_FILE), "native Location")
    loc = data["location"]["bytes"]
    require(len(loc) == 24 and struct.unpack_from("<II", loc, 16) == LOCATION_LINE_COL, "rebuilt Location line and column")
    vt = data["vtable"]
    require(len(vt["bytes"]) == 40 and vt["bytes"][:24] == nat["vtable_head"], "vtable drop, size and align")
    require(sorted(o for o, k, a in vt["relocations"]) == [24, 32], "rebuilt vtable has two method pointers")
    require(all(f is not None and image.exact_fde(f)[0] == f for f in nat["vtable_fns"]), "native vtable methods")
    return nat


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
    name, body, rel, data = build()
    again = build()
    require(again[1:3] == (body, rel), "repeat build differs")
    nat = check_data(image, data)
    rel_of = image.relative()
    copies, placed = [], {}
    for c in COPIES:
        native = target(c["start"], image)
        dest = destinations(image, c["start"], rel, body)
        here = place(body, rel, c["start"], dest)
        require(here == native, "placed body differs at %#x" % c["start"])
        require(caller_reaches(image, c["caller"], c["start"]), "router call")
        flips = 0
        for i in range(SIZE):
            for bit in range(8):
                bad = bytearray(here)
                bad[i] ^= 1 << bit
                require(bytes(bad) != native, "mutation must fail")
                flips += 1
        prefix = native[:min(r["offset"] for r in rel) - 1]
        copies.append(dict(
            start=hex(c["start"]), end=hex(c["start"] + SIZE), sha256=d.digest(native),
            destinations={k: hex(v) for k, v in sorted(dest.items())},
            got_targets={k: hex(rel_of[dest[k]]) for k in ("default", "once_call")},
            once_call_fde=[hex(x) for x in image.exact_fde(rel_of[dest["once_call"]])],
            direct_fdes={k: [hex(x) for x in image.exact_fde(dest[k])] for k in ("get", "from_args", "finish")},
            location=dict(file=nat["location"][1].decode(), line=nat["location"][0][0], col=nat["location"][0][1]),
            vtable=dict(words=[hex(w) for w in nat["vtable_words"][:3]], methods=[hex(f) for f in nat["vtable_fns"]]),
            router_call=hex(c["caller"]), router=c["router"],
            raw_equal_unplaced=sum(p == q for p, q in zip(body, native)), placed_equal=True,
            bit_flips_rejected=flips, call_free_prefix_len=len(prefix),
            call_free_prefix_hits_in_image=bytes(image.blob).count(prefix)))
        placed[c["start"]] = here
    return dict(
        size=SIZE, copies=copies,
        rebuilt=dict(symbol=name, size=len(body), sha256=d.digest(body), relocations=rel),
        flags=FLAGS, main_rs_sha256=d.digest((HERE / "main.rs").read_bytes()),
        ext_rs_sha256=d.digest((HERE / "ext.rs").read_bytes()),
        rustc=subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
    ), placed


NEGATIVE = ("ex.user_info(&{ user })", "ex.users.get(&{ user })")


def negative():
    image = d.read_target(d.NODE.read_bytes())
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        src = Path(temp) / "main.rs"
        text = (HERE / "main.rs").read_text()
        require(text.count(NEGATIVE[0]) == 1, "negative anchor")
        src.write_text(text.replace(*NEGATIVE))
        name, body, rel, data = build(source=src)
    c = COPIES[0]
    native = target(c["start"], image)
    require(len(body) == len(native), "negative size")
    here = place(body, rel, c["start"], destinations(image, c["start"], rel, body))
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
        (HERE / "records.json").write_text(text)
        for start, code in placed.items():
            (HERE / ("%x.hex" % start)).write_text(code.hex() + "\n")
    else:
        require((HERE / "records.json").read_text() == text, "records.json is stale")
        for start, code in placed.items():
            require(bytes.fromhex((HERE / ("%x.hex" % start)).read_text()) == code, "hex is stale")
    print(json.dumps(dict(placed_equal=[c["start"] for c in record["copies"]],
                          raw_equal_unplaced=[c["raw_equal_unplaced"] for c in record["copies"]])))


if __name__ == "__main__":
    main()
