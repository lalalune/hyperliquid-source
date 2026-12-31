"""RE-010 #3924. Router-2 name clone handler 0x532fe80 (264 B): rebuilt, compared relocation-qualified.

The rustc 1.95.0 object body is the window source. Its four relocation fields stay declared
relocations: their destinations are decoded from the target and checked for kind (GOT slot with a
RELATIVE or GLOB_DAT entry, or a direct call to an FDE start), never written into the body.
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

START, SIZE = 0x532fe80, 264
ROUTER_CALL, ROUTER = 0x55fb63c, "timed 0x55faa80"
FLAGS = ["--target", "x86_64-unknown-linux-gnu", "-Copt-level=3", "-Coverflow-checks=yes", "--edition", "2021",
         "-Ccodegen-units=16", "-Clto=thin"]
SYMBOL = re.compile(r"^_ZN2nc18name_clone_handler17h[0-9a-f]{16}E$")
FIELDS = (
    ("malloc", re.compile(r"^_rjem_malloc$"), (9, 41, 42), "got"),
    ("memcpy", re.compile(r"^memcpy$"), (9, 41, 42), "got"),
    ("set_name", re.compile(r"8set_name17h[0-9a-f]{16}E$"), (2, 4), "direct"),
    ("handle_error", re.compile(r"7raw_vec12handle_error"), (9, 41, 42), "got"),
)
NEGATIVE = ("match set_name(ex, user, a.name.as_str().to_owned()) { Ok(()) => {}, Err(e) => return Err(e) }", "set_name(ex, user, a.name.as_str().to_owned())?;")


def build(source=None):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        cmd = ["rustc", "+1.95.0", *FLAGS, "--crate-type=bin", "--crate-name=nc", "--emit=obj", "--out-dir", temp,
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
                    found.append((name, body, rel))
        require(len(found) == 1, "one name_clone_handler body")
        return found[0]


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


def target(image):
    require(image.exact_fde(START) == (START, START + SIZE), "native FDE extent")
    pos = image.offset(START)
    return bytes(image.blob[pos:pos + SIZE])


def compare(body, rel, native, image):
    require(len(body) == SIZE and len(rel) == len(FIELDS), "size and relocation count")
    relative, glob = dynamic_slots(bytes(image.blob))
    fields, masked = [], set()
    for r, (label, sym, kinds, how) in zip(sorted(rel, key=lambda r: r["offset"]), FIELDS):
        off = r["offset"]
        require(r["kind"] in kinds and r["addend"] == -4 and sym.search(r["symbol"]), "field " + label)
        require(body[off:off + 4] == bytes(4), "unplaced field " + label)
        value = START + off + 4 + struct.unpack_from("<i", native, off)[0]
        row = dict(offset=off, width=4, kind=r["kind"], addend=r["addend"], symbol=r["symbol"], label=label,
                   destination=hex(value))
        if how == "got":
            require(body[off - 2:off] == native[off - 2:off] == bytes([0xff, 0x15]), "indirect call " + label)
            if value in glob:
                row["got_entry"] = "GLOB_DAT " + glob[value]
                require(glob[value] == label, "GLOB_DAT name " + label)
            else:
                require(value in relative, "RELATIVE slot " + label)
                row["got_entry"] = "RELATIVE " + hex(relative[value])
                row["got_function_fde"] = [hex(x) for x in image.exact_fde(relative[value])]
        else:
            require(body[off - 1] == native[off - 1] == 0xE8, "direct call " + label)
            row["callee_fde"] = [hex(x) for x in image.exact_fde(value)]
        fields.append(row)
        masked |= set(range(off, off + 4))
    diff = [i for i in range(SIZE) if body[i] != native[i]]
    return fields, masked, diff


def run():
    image = d.read_target(d.NODE.read_bytes())
    name, body, rel = build()
    require(build()[1:] == (body, rel), "repeat build differs")
    native = target(image)
    fields, masked, diff = compare(body, rel, native, image)
    require(set(diff) <= masked, "difference outside relocation fields")
    pos = image.offset(ROUTER_CALL)
    require(image.blob[pos] == 0xE8 and ROUTER_CALL + 5 + struct.unpack_from("<i", image.blob, pos + 1)[0] == START,
            "router call")
    record = dict(
        start=hex(START), end=hex(START + SIZE), target_sha256=d.digest(native), router_call=hex(ROUTER_CALL),
        router=ROUTER, rebuilt=dict(symbol=name, size=len(body), sha256=d.digest(body)),
        relocations=fields, relocation_bytes=len(masked), raw_equal_bytes=SIZE - len(diff),
        non_relocation_differences=sorted(set(diff) - masked), flags=FLAGS,
        main_rs_sha256=d.digest((HERE / "main.rs").read_bytes()),
        rustc=subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    return record, body


def negative():
    image = d.read_target(d.NODE.read_bytes())
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        src = Path(temp) / "main.rs"
        text = (HERE / "main.rs").read_text()
        require(text.count(NEGATIVE[0]) == 1, "negative anchor")
        src.write_text(text.replace(*NEGATIVE))
        name, body, rel = build(source=src)
    native = target(image)
    if len(body) != SIZE:
        return dict(variant=NEGATIVE[1], size=len(body), relocation_qualified=False)
    fields, masked, diff = compare(body, rel, native, image)
    return dict(variant=NEGATIVE[1], size=len(body), relocation_qualified=set(diff) <= masked,
                non_relocation_differences=len(set(diff) - masked))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--negative", action="store_true")
    args = ap.parse_args(argv)
    if args.negative:
        out = negative()
        require(not out["relocation_qualified"], "negative control must fail")
        print(json.dumps(out, sort_keys=True))
        return
    record, body = run()
    text = json.dumps(record, indent=1, sort_keys=True) + "\n"
    if args.write:
        (HERE / "records.json").write_text(text)
        (HERE / "rebuilt.hex").write_text(body.hex() + "\n")
    else:
        require((HERE / "records.json").read_text() == text, "records.json is stale")
        require(bytes.fromhex((HERE / "rebuilt.hex").read_text()) == body, "rebuilt.hex is stale")
    print(json.dumps(dict(start=record["start"], raw_equal=record["raw_equal_bytes"], size=SIZE,
                          relocation_bytes=record["relocation_bytes"],
                          fields=[(f["label"], f["destination"], f.get("got_entry", "direct")) for f in record["relocations"]]), sort_keys=True))


if __name__ == "__main__":
    sys.exit(main())
