"""RE-010 #3924. Derived PartialEq for a {String, L1Map} struct at 0x283c9b0 (74 B): rebuilt, compared relocation-qualified.

The rustc 1.95.0 object body is the window source. Its two relocation fields stay declared relocations:
the GOT call to bcmp (String bytes) and the tail jump to L1Map<u64, [u64; 5]>::eq. Their destinations are
decoded from the target and checked for kind (a GOT slot with a RELATIVE or GLOB_DAT entry, or a jump to an
FDE start), never written into the body. The only reference to 0x283c9b0 is a tail jump from the enum
PartialEq at 0x293a3a0.
"""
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
SPEC = importlib.util.spec_from_file_location(
    "dispatch_switches_115", HERE.parent / "RE-010-node115-dispatch-switches/verify.py")
d = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(d)
require = d.require

SIZE = 74
COPIES = [
    [0x283c9b0, 0x293a43a, "enum PartialEq 0x293a3a0 (tail jump)", "a"],
]
EXTRA_CALLS = {0x283c9b0: [0x293a43a]}
FLAGS = ["--target", "x86_64-unknown-linux-gnu", "-Copt-level=3", "-Coverflow-checks=yes", "--edition", "2021",
         "-Ccodegen-units=16", "-Clto=thin"]
SYMBOL = re.compile(r"^_ZN50_.LT.ne..Named.u20.as.u20.core..cmp..PartialEq.GT.2eq17h[0-9a-f]{16}E\Z")
GOT = [9, 41, 42]
DIRECT = [2, 4]
FIELDS = [
    ["bcmp", re.compile(r"^bcmp\Z"), GOT, "got"],
    ["l1map_eq", re.compile(r"ne..L1Map.LT.K.C.V.GT..u20.as.u20.core..cmp..PartialEq.GT.2eq17h[0-9a-f]{16}E\Z"), DIRECT, "jump"],
]
NEGATIVE = ("    pub name: String,\n    pub map: L1Map<u64, [u64; 5]>,\n", "    pub map: L1Map<u64, [u64; 5]>,\n    pub name: String,\n")


def build(source=None):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        cmd = ["rustc", "+1.95.0", *FLAGS, "--crate-type=bin", "--crate-name=ne", "--emit=obj", "--out-dir", temp,
               "-Awarnings", str(source or HERE / "main.rs")]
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
                    found.append((name, body, rel, None, None))
        require(len(found) == 1, "one Named eq body")
        return {"a": found[0]}


def sections(blob):
    shoff, = struct.unpack_from("<Q", blob, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", blob, 0x3A)
    raw = [struct.unpack_from("<IIQQQQIIQQ", blob, shoff + i * shentsize) for i in range(shnum)]
    names = raw[shstrndx]
    out = dict()
    for s in raw:
        start = names[4] + s[0]
        out[blob[start:blob.index(0, start)].decode()] = s
    return out


def dynamic_slots(blob):
    secs = sections(blob)
    def table(name):
        s = secs[name]
        return blob[s[4]:s[4] + s[5]]
    dynsym, dynstr = table(".dynsym"), table(".dynstr")
    relative, glob = dict(), dict()
    for va, info, addend in struct.iter_unpack("<QQq", table(".rela.dyn")):
        if info & 0xffffffff == 8:
            relative[va] = addend
        elif info & 0xffffffff == 6:
            n = struct.unpack_from("<I", dynsym, (info >> 32) * 24)[0]
            glob[va] = dynstr[n:dynstr.index(0, n)].decode()
    return relative, glob


def target(image, start):
    require(image.exact_fde(start) == (start, start + SIZE), "native FDE extent %#x" % start)
    pos = image.offset(start)
    return bytes(image.blob[pos:pos + SIZE])


def fde_of(image, va):
    try:
        return [hex(x) for x in image.exact_fde(va)]
    except Exception:
        return None


def compare(body, rel, native, image, start, slots=None, arms=None, lits=None):
    require(len(body) == SIZE and len(rel) == len(FIELDS), "size and relocation count")
    relative, glob = slots or dynamic_slots(bytes(image.blob))
    fields, masked = [], set()
    for r, (label, sym, kinds, how) in zip(sorted(rel, key=lambda r: r["offset"]), FIELDS):
        off = r["offset"]
        data = how == "table" or isinstance(how, bytes)
        require(r["kind"] in kinds and (data or r["addend"] == -4) and sym.search(r["symbol"]), "field " + label)
        require(body[off:off + 4] == bytes(4), "unplaced field " + label)
        value = start + off + 4 + struct.unpack_from("<i", native, off)[0]
        row = dict(offset=off, width=4, kind=r["kind"], addend=r["addend"], symbol=r["symbol"], label=label,
                   destination=hex(value))
        if how == "table":
            require(body[off - 3:off] == native[off - 3:off] == bytes([0x48, 0x8d, 0x0d]), "lea table " + label)
            pos = image.offset(value)
            target_arms = [value + struct.unpack_from("<i", image.blob, pos + 4 * i)[0] - start for i in range(TABLE_ARMS)]
            require(target_arms == arms, "jump table arms")
            row["arms"] = [hex(a) for a in target_arms]
        elif isinstance(how, bytes):
            require(body[off - 3:off] == native[off - 3:off] == bytes([0x48, 0x8d, 0x0d]), "lea literal " + label)
            rebuilt = lits[off][r["addend"] + 4:r["addend"] + 4 + len(how)]
            pos = image.offset(value)
            require(rebuilt == how == bytes(image.blob[pos:pos + len(how)]), "literal " + label)
            row["literal"] = how.decode()
        elif how in ("got", "gotload"):
            if how == "got":
                require(body[off - 2:off] == native[off - 2:off] == bytes([0xff, 0x15]), "indirect call " + label)
            else:
                require(body[off - 3:off] == native[off - 3:off] and body[off - 3] in (0x48, 0x4c) and body[off - 2] == 0x8b,
                        "GOT load " + label)
            if value in glob:
                row["got_entry"] = "GLOB_DAT " + glob[value]
                require(glob[value] == label, "GLOB_DAT name " + label)
            else:
                require(value in relative, "RELATIVE slot " + label)
                row["got_entry"] = "RELATIVE " + hex(relative[value])
                row["got_function_fde"] = fde_of(image, relative[value])
        else:
            op = 0xE9 if how == "jump" else 0xE8
            require(body[off - 1] == native[off - 1] == op, "direct call or jump " + label)
            row["callee_fde"] = fde_of(image, value)
        fields.append(row)
        masked |= set(range(off, off + 4))
    diff = [i for i in range(SIZE) if body[i] != native[i]]
    return fields, masked, diff


def run():
    image = d.read_target(d.NODE.read_bytes())
    slots = dynamic_slots(bytes(image.blob))
    bodies = build()
    require(build() == bodies, "repeat build differs")
    copies, callee_map = [], dict()
    for start, call, router, layout in COPIES:
        for extra in EXTRA_CALLS[start]:
            pos = image.offset(extra)
            require(image.blob[pos] in (0xE8, 0xE9) and extra + 5 + struct.unpack_from("<i", image.blob, pos + 1)[0] == start,
                    "dispatcher call %#x" % extra)
        name, body, rel, arms, lits = bodies[layout]
        native = target(image, start)
        fields, masked, diff = compare(body, rel, native, image, start, slots, arms, lits)
        require(set(diff) <= masked, "difference outside relocation fields at %#x" % start)
        pos = image.offset(call)
        require(image.blob[pos] in (0xE8, 0xE9) and call + 5 + struct.unpack_from("<i", image.blob, pos + 1)[0] == start,
                "router call %#x" % call)
        for f in fields:
            if "arms" in f or "literal" in f:
                continue
            seen = callee_map.setdefault(f["symbol"], f["destination"])
            require(seen == f["destination"], "one destination per rebuilt symbol: " + f["symbol"])
        copies.append(dict(start=start, end=start + SIZE, layout=layout, target_sha256=d.digest(native),
                           router_call=hex(call), router=router, dispatcher_calls=[hex(x) for x in EXTRA_CALLS[start]], relocations=fields, relocation_bytes=len(masked),
                           raw_equal_bytes=SIZE - len(diff)))
    dests = [d_ for d_ in callee_map.values()]
    require(len(set(dests)) == len(dests), "distinct rebuilt symbols reach distinct destinations")
    record = dict(size=SIZE, copies=copies, symbol_destinations=callee_map,
                  rebuilt={k: dict(symbol=v[0], size=len(v[1]), sha256=d.digest(v[1]),
                                   source="rebuilt-%s.hex" % k) for k, v in sorted(bodies.items())},
                  flags=FLAGS, main_rs_sha256=d.digest((HERE / "main.rs").read_bytes()),
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    return record, {k: v[1] for k, v in bodies.items()}


def negative():
    image = d.read_target(d.NODE.read_bytes())
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        src = Path(temp) / "main.rs"
        text = (HERE / "main.rs").read_text()
        require(text.count(NEGATIVE[0]) == 1, "negative anchor")
        src.write_text(text.replace(*NEGATIVE))
        name, body, rel, arms, lits = build(source=src)["a"]
    start = COPIES[0][0]
    native = target(image, start)
    if len(body) != SIZE or len(rel) != len(FIELDS):
        return dict(variant=NEGATIVE[1].strip(), size=len(body), relocations=len(rel), relocation_qualified=False)
    try:
        fields, masked, diff = compare(body, rel, native, image, start, None, arms, lits)
    except ValueError as err:
        return dict(variant=NEGATIVE[1].strip(), size=len(body), relocation_qualified=False, failed_check=str(err))
    return dict(variant=NEGATIVE[1].strip(), size=len(body), relocation_qualified=set(diff) <= masked,
                non_relocation_differences=len(set(diff) - masked))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--negative", action="store_true")
    args = ap.parse_args(argv)
    if args.negative:
        out = negative()
        require(not out["relocation_qualified"], "negative control must fail")
        print(json.dumps(out))
        return
    record, bodies = run()
    text = json.dumps(record, indent=1) + "\n"
    if args.write:
        (HERE / "records.json").write_text(text)
        for k, body in bodies.items():
            (HERE / ("rebuilt-%s.hex" % k)).write_text(body.hex() + "\n")
    else:
        require((HERE / "records.json").read_text() == text, "records.json is stale")
        for k, body in bodies.items():
            require(bytes.fromhex((HERE / ("rebuilt-%s.hex" % k)).read_text()) == body, "rebuilt-%s.hex is stale" % k)
    for c in record["copies"]:
        print(json.dumps(dict(start=hex(c["start"]), router=c["router"], layout=c["layout"], raw_equal=c["raw_equal_bytes"], size=SIZE,
                              relocation_bytes=c["relocation_bytes"],
                              fields=[(f["label"], f["destination"], f.get("got_entry", "data" if ("arms" in f or "literal" in f) else "direct")) for f in c["relocations"]])))


if __name__ == "__main__":
    sys.exit(main())
