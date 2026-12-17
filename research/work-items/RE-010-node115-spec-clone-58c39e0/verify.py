#!/usr/bin/env python3
"""RE-010 #3924. Router-2 spec clone handler 0x58c39e0 (234 B) rebuilt and placed (two GOT calls, one direct call, one Location)."""
import argparse
from copy import deepcopy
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

SIZE = 234
COPIES = (
    dict(start=0x58c39e0, caller=0x55fb854, router="timed 0x55faa80"),
)
FLAGS = ["-Copt-level=3", "-Coverflow-checks=yes", "--edition", "2021",
         "-Ccodegen-units=16", "-Clto=thin"]
SYMBOL = re.compile(r"^_ZN\d+\w+?18spec_clone_handler17h[0-9a-f]{16}E$")
CLONE_SUBTREE = 0x523bda0
LOCATION = 0x64a3eb8
LOCATION_FIELDS = (90, 306, 46)
LOCATION_FILE = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/map.rs"
FIELDS = (
    dict(name="clone_subtree", pattern=re.compile(r"clone_subtree17h[0-9a-f]{16}E(\.llvm\.\d+)?$"), kinds=(2, 4), opcode=b"\xe8", via="direct"),
    dict(name="put", pattern=re.compile(r"^_ZN3ext3put17h[0-9a-f]{16}E$"), kinds=(9, 41), opcode=b"\xff\x15", via="got"),
    dict(name="location", pattern=re.compile(r"^anon\.[0-9a-f]{32}\.\d+\."), kinds=(2,), opcode=b"\x8d\x3d", via="data"),
    dict(name="unwrap_failed", pattern=re.compile(r"4core6option13unwrap_failed"), kinds=(9, 41), opcode=b"\xff\x15", via="got"),
)


def build(extra=(), source=None):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "--crate-type=rlib", "--crate-name=ext",
                        "--out-dir", temp, "-Awarnings", str(HERE / "ext.rs")], check=True, cwd=ROOT)
        cmd = ["rustc", "+1.95.0", *FLAGS, *extra, "--extern", "ext=" + temp + "/libext.rlib", "--crate-type=bin",
               "--crate-name=sc", "--emit=obj", "--out-dir", temp, "-Csave-temps", "-Awarnings",
               str(source or HERE / "main.rs")]
        subprocess.run(cmd, check=True, cwd=ROOT)
        found, locations, clones = [], {}, {}
        for path in sorted(Path(temp).glob("*.o")):
            obj = d.Object(path.read_bytes())
            for sym, index, value, size in obj.symbols:
                if FIELDS[2]["pattern"].match(sym) and 0 < index < len(obj.sections):
                    data = obj.data[obj.sections[index]["name"]]
                    locations.setdefault(sym, []).append((path, bytes(data[value:value + size])))
            for name, index, value, size in obj.functions:
                if index and size and FIELDS[0]["pattern"].search(name):
                    clones.setdefault(name, []).append(path)
                text = ".text." + name
                if SYMBOL.match(name) and text in obj.data:
                    body = obj.data[text]
                    require(value == 0 and size == len(body), "function extent")
                    rel = [dict(offset=o, kind=k, symbol=s, addend=a) for o, k, s, a in obj.relocations(text)]
                    found.append((name, body, rel))
        require(len(found) == 1, "one spec_clone_handler body")
        name, body, rel = found[0]
        symbols = {field_of(r)["name"]: r["symbol"] for r in rel}
        loc = locations.get(symbols["location"], [])
        require(len(loc) == 1 and len(loc[0][1]) == 24, "rebuilt Location defined")
        owner, data = loc[0]
        require(clones.get(symbols["clone_subtree"]) == [owner], "clone and Location must share a defining object")
        return name, body, rel, struct.unpack_from("<QII", data, 8)


def field_of(r):
    hits = [f for f in FIELDS if f["pattern"].search(r["symbol"])]
    require(len(hits) == 1, "relocation symbol " + r["symbol"])
    return hits[0]


def destinations(image, start, rel):
    out = {}
    for r in rel:
        f = field_of(r)
        if f["via"] == "direct":
            out[f["name"]] = CLONE_SUBTREE
        elif f["via"] == "data":
            out[f["name"]] = LOCATION
        else:
            pos = image.offset(start + r["offset"])
            require(bytes(image.blob[pos - 2:pos]) == f["opcode"], "native GOT call")
            slot = start + r["offset"] + 4 + struct.unpack_from("<i", image.blob, pos)[0]
            require(slot in image.relative(), "GOT slot has a RELATIVE entry")
            out[f["name"]] = slot
    return out


def place(body, rel, start, dest):
    require(len(rel) == len(FIELDS), "four relocations")
    out = bytearray(body)
    names = []
    for r in rel:
        f = field_of(r)
        off = r["offset"]
        require(r["kind"] in f["kinds"] and r["addend"] == -4, "relocation kind " + f["name"])
        require(body[off - len(f["opcode"]):off] == f["opcode"] and body[off:off + 4] == bytes(4), "field " + f["name"])
        out[off:off + 4] = struct.pack("<i", dest[f["name"]] + r["addend"] - (start + off))
        names.append(f["name"])
    require(sorted(names) == sorted(f["name"] for f in FIELDS), "each field once")
    return bytes(out)


def native_location(image):
    pos = image.offset(LOCATION)
    ptr = image.relative()[LOCATION]
    length, line, col = struct.unpack_from("<QII", image.blob, pos + 8)
    fpos = image.offset(ptr)
    return (length, line, col), bytes(image.blob[fpos:fpos + length])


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
    name, body, rel, loc = build()
    require(build()[1:] == (body, rel, loc), "repeat build differs")
    fields, file = native_location(image)
    require(fields == LOCATION_FIELDS and file == LOCATION_FILE, "native Location")
    require(tuple(loc[1:]) == LOCATION_FIELDS[1:], "rebuilt Location line and column")
    copies, placed = [], {}
    for c in COPIES:
        native = target(c["start"], image)
        dest = destinations(image, c["start"], rel)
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
        rel_of = image.relative()
        prefix = native[:min(r["offset"] for r in rel) - 1]
        copies.append(dict(
            start=hex(c["start"]), end=hex(c["start"] + SIZE), sha256=d.digest(native),
            destinations={k: hex(v) for k, v in sorted(dest.items())},
            got_targets={k: hex(rel_of[dest[k]]) for k in ("put", "unwrap_failed")},
            got_target_fdes={k: [hex(x) for x in image.exact_fde(rel_of[dest[k]])] for k in ("put", "unwrap_failed")},
            clone_subtree_fde=[hex(x) for x in image.exact_fde(CLONE_SUBTREE)],
            location=dict(file=file.decode(), line=fields[1], col=fields[2], rebuilt_line_col=list(loc[1:])),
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


def comparison_text(record):
    """Keep every field except the shared ThinLTO promotion number of the two local definitions."""
    view = deepcopy(record)
    ids = {}
    for relocation in view["rebuilt"]["relocations"]:
        role = field_of(relocation)["name"]
        if role in ("clone_subtree", "location"):
            stem, sep, number = relocation["symbol"].rpartition(".llvm.")
            require(sep and re.fullmatch(r"[0-9]+", number), "missing numeric ThinLTO suffix")
            ids[role] = number
            relocation["symbol"] = stem
    require(len(ids) == 2 and len(set(ids.values())) == 1, "inconsistent ThinLTO promotion numbers")
    return json.dumps(view, indent=1)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args(argv)
    record, placed = run()
    text = json.dumps(record, indent=1) + "\n"
    if args.write:
        (HERE / "records.json").write_text(text)
        for start, code in placed.items():
            (HERE / ("%x.hex" % start)).write_text(code.hex() + "\n")
    else:
        archived = (HERE / "records.json").read_text()
        original = json.loads(archived)
        require(archived == json.dumps(original, indent=1) + "\n" and
                comparison_text(original) == comparison_text(record), "records.json is stale")
        for start, code in placed.items():
            require(bytes.fromhex((HERE / ("%x.hex" % start)).read_text()) == code, "hex is stale")
    print(json.dumps(dict(placed_equal=[c["start"] for c in record["copies"]],
                          raw_equal_unplaced=[c["raw_equal_unplaced"] for c in record["copies"]])))


if __name__ == "__main__":
    main()
