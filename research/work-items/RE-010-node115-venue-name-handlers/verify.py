"""RE-010 #3924. Venue name handler (466 B, three router copies): rebuilt, compared relocation-qualified.

The rustc 1.95.0 object body is the window source. Its four relocation fields stay declared
relocations: their destinations are decoded from the target and checked for kind (GOT slot with a
RELATIVE or GLOB_DAT entry, or a direct call to an FDE start), never written into the body.
The three copies call different callee bodies, so they are three monomorphs (state markers) of one source.
PC32 data fields (three message literals, one jump table) are checked by content: the literal bytes at the
target destination equal the rebuilt literal, and the target jump table arms land on the rebuilt case labels.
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

SIZE = 466
COPIES = [
    [0x59f6fa0, 0x55f9b4e, "timed 0x55f99b0", "a"],
    [0x59f7180, 0x55fac1e, "timed 0x55faa80", "b"],
    [0x2668210, 0x2bdbc52, "direct 0x2bdbaa0", "c"],
]
FLAGS = ["--target", "x86_64-unknown-linux-gnu", "-Copt-level=3", "-Coverflow-checks=yes", "--edition", "2021",
         "-Ccodegen-units=16", "-Clto=thin"]
SYMBOL = re.compile(r"^_ZN2vn20venue_name_handler_([abc])17h[0-9a-f]{16}E$")
GOT = [9, 41, 42]
DIRECT = [2, 4]
PC32 = [2]
LEN_MSG = b"venue name must be between 2 and 4 characters long"
CANON_MSG = b"venue name cannot use canonical name"
LOWER_MSG = b"venue name only accepts lower case characters"
LITERAL = re.compile(r"^\.rodata\.\.Lanon\.")
FIELDS = [
    ["deactivate", re.compile(r"10deactivate17h[0-9a-f]{16}E$"), DIRECT, "direct"],
    ["_rjem_malloc", re.compile(r"^_rjem_malloc$"), GOT, "got"],
    ["memcpy", re.compile(r"^memcpy$"), GOT, "got"],
    ["_rjem_sdallocx", re.compile(r"^_rjem_sdallocx$"), GOT, "got"],
    ["check_venue_name", re.compile(r"^check_venue_name$"), GOT, "got"],
    ["jump_table", re.compile(r"^\.rodata\._ZN2vn20venue_name_handler_"), PC32, "table"],
    ["len_msg", LITERAL, PC32, LEN_MSG],
    ["lower_msg", LITERAL, PC32, LOWER_MSG],
    ["register", re.compile(r"8register17h[0-9a-f]{16}E$"), DIRECT, "direct"],
    ["canon_msg", LITERAL, PC32, CANON_MSG],
    ["_rjem_sdallocx", re.compile(r"^_rjem_sdallocx$"), GOT, "got"],
    ["handle_error", re.compile(r"7raw_vec12handle_error"), GOT, "got"],
    ["_rjem_sdallocx", re.compile(r"^_rjem_sdallocx$"), GOT, "got"],
    ["_Unwind_Resume", re.compile(r"^_Unwind_Resume$"), DIRECT, "direct"],
]
TABLE_ARMS = 4
NEGATIVE = ("            let mut r: Result<String, ActionError> = Ok(name);\n            if too_long { r = Err(ActionError::TooLong); }\n            let name = r?;",
            "            if too_long { return Err(ActionError::TooLong); }")


def build(source=None):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        cmd = ["rustc", "+1.95.0", *FLAGS, "--crate-type=bin", "--crate-name=vn", "--emit=obj", "--out-dir", temp,
               "-Csave-temps", "-Awarnings", str(source or HERE / "main.rs")]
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
                    table = obj.data[".rodata." + name]
                    require(table == bytes(4 * TABLE_ARMS), "unplaced jump table")
                    arms = []
                    for off, kind, label, addend in obj.relocations(".rodata." + name):
                        require((off, kind, label) == (4 * len(arms), 2, text), "jump table relocation")
                        arms.append(addend - off)
                    lits = {r["offset"]: obj.data[r["symbol"]] for r in rel if LITERAL.search(r["symbol"])}
                    found.append((name, body, rel, arms, lits))
        require(sorted(SYMBOL.match(f[0]).group(1) for f in found) == ["a", "b", "c"], "one body per layout")
        return {SYMBOL.match(f[0]).group(1): f for f in found}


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
            require(body[off - 1] == native[off - 1] == 0xE8, "direct call " + label)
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
        name, body, rel, arms, lits = bodies[layout]
        native = target(image, start)
        fields, masked, diff = compare(body, rel, native, image, start, slots, arms, lits)
        require(set(diff) <= masked, "difference outside relocation fields at %#x" % start)
        pos = image.offset(call)
        require(image.blob[pos] == 0xE8 and call + 5 + struct.unpack_from("<i", image.blob, pos + 1)[0] == start,
                "router call %#x" % call)
        for f in fields:
            if "arms" in f or "literal" in f:
                continue
            seen = callee_map.setdefault(f["symbol"], f["destination"])
            require(seen == f["destination"], "one destination per rebuilt symbol: " + f["symbol"])
        copies.append(dict(start=start, end=start + SIZE, layout=layout, target_sha256=d.digest(native),
                           router_call=hex(call), router=router, relocations=fields, relocation_bytes=len(masked),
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
        text = (HERE / "main.rs").read_text(encoding="utf-8")
        require(text.count(NEGATIVE[0]) == 1, "negative anchor")
        src.write_text(text.replace(*NEGATIVE), encoding="utf-8")
        name, body, rel, arms, lits = build(source=src)["a"]
    start = COPIES[0][0]
    native = target(image, start)
    if len(body) != SIZE or len(rel) != len(FIELDS):
        return dict(variant=NEGATIVE[1].strip(), size=len(body), relocations=len(rel), relocation_qualified=False)
    fields, masked, diff = compare(body, rel, native, image, start, None, arms, lits)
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
        (HERE / "records.json").write_text(text, encoding="utf-8")
        for k, body in bodies.items():
            (HERE / ("rebuilt-%s.hex" % k)).write_text(body.hex() + "\n", encoding="utf-8")
    else:
        require((HERE / "records.json").read_text(encoding="utf-8") == text, "records.json is stale")
        for k, body in bodies.items():
            require(bytes.fromhex((HERE / ("rebuilt-%s.hex" % k)).read_text(encoding="utf-8")) == body, "rebuilt-%s.hex is stale" % k)
    for c in record["copies"]:
        print(json.dumps(dict(start=hex(c["start"]), router=c["router"], layout=c["layout"], raw_equal=c["raw_equal_bytes"], size=SIZE,
                              relocation_bytes=c["relocation_bytes"],
                              fields=[(f["label"], f["destination"], f.get("got_entry", "data" if ("arms" in f or "literal" in f) else "direct")) for f in c["relocations"]])))


if __name__ == "__main__":
    sys.exit(main())
