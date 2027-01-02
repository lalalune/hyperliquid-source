"""Rebuild both indexed credit methods and bind every masked operand offline."""
import hashlib
import json
import re
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require
from elf_index import sections
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = ROOT / "src/node115-fees/indexed-credit"
SLOT = 0x64E4EA8
COMMON = [("4hash17", 0x4717440), ("4find17", 0x3EE6280), ("8user_row17", 0x4717C50),
          ("5entry17", 0x3CD7AA0), ("6ensure17", 0x3F14BC0)]
SECONDARY = [("5entry17", 0x3CD5840), ("6ensure17", 0x3F171D0),
             ("5entry17", 0x3CD0DA0), ("6ensure17", 0x3F14F20)]
METHODS = [
    ("credit_extra", 0x3C1A3F0, 0x3C1A50B, COMMON, 0x6493948, [0x4489B71]),
    ("credit_secondary", 0x3C1A250, 0x3C1A3EB, COMMON + SECONDARY, 0x6487460,
     [0x3C1B29B, 0x3C1B315]),
]


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def build():
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as out:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                        "--target-dir", out, "--", "--emit=obj"], cwd=CRATE, check=True)
        obj, = (Path(out) / "release/deps").glob("node115_indexed_fee_credit-*.o")
        return obj.read_bytes()


def extract(obj, method, size):
    require(struct.unpack_from("<HH", obj, 16) == (1, 62), "expected x86-64 ET_REL")
    secs = sections(obj)
    data = {s["name"]: obj[s["offset"]:s["offset"] + s["size"]] for s in secs}
    names = data[".strtab"]
    syms = []
    for n, info, _, idx, value, length in struct.iter_unpack("<IBBHQQ", data[".symtab"]):
        name = names[n:names.index(0, n)].decode()
        if info & 15 == 3:
            name = secs[idx]["name"]
        syms.append((name, info & 15, idx, value, length))
    (name, _, idx, value, length), = [s for s in syms if s[1] == 2 and method + "17h" in s[0]]
    section = ".text." + name
    body = data[section]
    require(secs[idx]["name"] == section and value == 0 and length == len(body) == size,
            "compiled function extent")
    fields = []
    for off, info, addend in struct.iter_unpack("<QQq", data[".rela" + section]):
        sym, _, dest, pos, _ = syms[info >> 32]
        require(addend == -4 and pos == 0 and body[off:off+4] == bytes(4), "RELA field")
        fields.append(dict(offset=off, width=4, kind=info & 0xffffffff, addend=addend,
                           symbol=sym, source_section_bytes=secs[dest]["size"]))
    return name, body, fields


def validate(source, target, start, fields):
    result = compare(source, target, fields)
    require(result["relocation_qualified"], "non-relocation difference")
    require(len({f["offset"] for f in fields}) == len(fields), "duplicate relocation field offset")
    for field in fields:
        off = field["offset"]
        linked = start + off + 4 + struct.unpack_from("<i", target, off)[0]
        require(linked == field["destination"], "wrong linked operand")
    return result


def stable_symbols(text):
    """Retain symbol paths, section indices and the partition into distinct instances."""
    instances = {}
    def replace(match):
        prefix, digest = match.groups()
        index = instances.setdefault((prefix, digest), len(instances))
        return f'{prefix}#{index}'

    text = re.sub(r'(?<= "symbol": ")([^"\n]*17h)([0-9a-f]{16})(?=E")', replace, text)
    return re.sub(r'(?<= "symbol": ")(\.data\.rel\.ro\.\.Lanon\.)([0-9a-f]{32})(?=\.\d+")',
                  replace, text)


def main():
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == SHA, "expected pinned #115")
    secs = sections(image)

    def read(va, length):
        s, = [s for s in secs if s["flags"] & 2 and s["type"] != 8
              and s["address"] <= va and va + length <= s["address"] + s["size"]]
        start = s["offset"] + va - s["address"]
        return image[start:start+length]

    _, frames, _ = fde_extents(image)

    def frame(va):
        f, = [f for f in frames if f["start"] == va]
        require(f["section"] == ".text", "wrong FDE section")
        return f

    rela, = [s for s in secs if s["name"] == ".rela.dyn"]
    entries = list(struct.iter_unpack("<QQq", read(rela["address"], rela["size"])))

    def relative(address):
        (kind, addend), = [(k, a) for slot, k, a in entries if slot == address]
        require(kind == 8, "expected relative relocation")
        return addend

    require(relative(SLOT) == 0x4524E40, "overflow handler")
    obj = build()
    require(obj == build(), "independent objects differ")
    records, rebuilt = [], b""
    for method, start, end, calls, location, callers in METHODS:
        fde = frame(start)
        require(fde["end"] == end, "wrong target extent")
        target = read(start, end-start)
        for site in callers:
            opcode, disp = struct.unpack("<Bi", read(site, 5))
            require(opcode == 0xe8 and site + 5 + disp == start, "caller")
        length, line, col = struct.unpack("<QII", read(location + 8, 16))
        path = read(relative(location), length).decode()
        expected = ("l1/src/qtys/impl_ntl.rs", 682, 1) if method == "credit_extra" else (
            "l1/src/qtys/mod.rs", 835, 1)
        require((path, line, col) == expected, "overflow source location")
        name, body, fields = extract(obj, method, end-start)
        order = [(4, sym, va) for sym, va in calls]
        order += [(2, ".data.rel.ro.", location), (9, "15report_overflow17", SLOT)] * len(callers)
        for field, (kind, fragment, dest) in zip(fields, order, strict=True):
            require(field["kind"] == kind and fragment in field["symbol"], "wrong ELF binding")
            field["destination"] = dest
            if kind != 2:
                callee = frame(dest if kind == 4 else relative(dest))
                field["callee_bytes"] = callee["end"] - callee["start"]
        result = validate(body, target, start, fields)
        for i in range(len(target)):
            changed = bytearray(target)
            changed[i] ^= 1
            try:
                validate(body, changed, start, fields)
            except ValueError:
                continue
            raise ValueError(f"{method} undetected change at +{i}")
        records.append(dict(method=method, symbol=name, start=start, end=end, fde=fde["fde"],
                            callers=callers, overflow_location=expected, target_hex=target.hex(),
                            target_body_sha256=sha(target), source_offset=len(rebuilt),
                            source_body_sha256=sha(body), relocations=fields, comparison=result,
                            mutations_rejected=len(target)))
        rebuilt += body
        print(method, hex(start), result)
    report = dict(target_sha256=SHA, source_sha256=sha((CRATE / "src/lib.rs").read_bytes()),
                  lock_sha256=sha((CRATE / "Cargo.lock").read_bytes()),
                  overflow_handler=hex(relative(SLOT)), records=records)
    for filename, text in [("records.json", json.dumps(report, indent=2)), ("rebuilt.hex", rebuilt.hex())]:
        path = HERE / filename
        if sys.argv[1:] == ["--write"]:
            path.write_text(text + "\n")
        saved = path.read_text()
        if filename == "records.json":
            saved, text = stable_symbols(saved), stable_symbols(text)
        require(saved == text + "\n", filename + " drift")
    print("RE-004 #115", SHA, "two identical objects,", len(rebuilt), "corruptions rejected")


if __name__ == "__main__":
    main()
