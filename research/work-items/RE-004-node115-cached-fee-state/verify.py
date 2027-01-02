"""Offline RE-004 comparison of the #115 cached fee selector."""
import hashlib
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
from byte_progress import compare, require
from elf_index import sections
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SOURCE = "src/node115-fees/src/cached_state.rs"
START, END, SLOT = 0x3C18260, 0x3C18389, 0x64E6A50
BINDINGS = [(24, 2, 0x453B70), (60, 2, 0x455BB0), (68, 2, 0x4543C0),
            (101, 4, 0x4716F00)]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "selector.o"
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--crate-type=lib",
                        "--emit=obj", "-Copt-level=3", "-Coverflow-checks=on",
                        SOURCE, "-o", path], cwd=ROOT, check=True)
        return path.read_bytes()


def extract(obj, read):
    require(struct.unpack_from("<HH", obj, 16) == (1, 62), "expected x86-64 ET_REL")
    secs = sections(obj)
    data = {s["name"]: obj[s["offset"]:s["offset"] + s["size"]] for s in secs}
    names = data[".strtab"]
    syms = []
    for n, info, _, idx, value, size in struct.iter_unpack("<IBBHQQ", data[".symtab"]):
        syms.append((names[n:names.index(0, n)].decode(), info & 15, idx, value, size))
    (name, _, index, value, size), = [s for s in syms if s[1] == 2 and "14user_fee_state" in s[0]]
    section = ".text." + name
    body = data[section]
    require(secs[index]["name"] == section and value == 0 and size == len(body) == END - START,
            "source extent")
    relocations = []
    rows = struct.iter_unpack("<QQq", data[".rela" + section])
    for (off, info, addend), (offset, kind, va) in zip(rows, BINDINGS, strict=True):
        require((off, info & 0xffffffff, addend) == (offset, kind, -4)
                and body[off:off+4] == bytes(4), "unexpected relocation")
        sym, _, idx, pos, _ = syms[info >> 32]
        dest = secs[idx]["name"]
        if kind == 2:
            require(dest == ".rodata.cst16" and data[dest][pos:pos+16] == read(va, 16),
                    "SIMD mask mismatch")
        else:
            require(pos == 0 and "6lookup" in dest and body[off-1] == 0xe8, "wrong callee")
        relocations.append(dict(offset=off, width=4, kind=kind, addend=addend,
                                symbol=sym or dest, target_va=hex(va)))
    return body, name, relocations


def validate(body, target, rels):
    result = compare(body, target, rels)
    require(result["relocation_qualified"], "non-relocation difference")
    for off, _, va in BINDINGS:
        require(0 <= off <= len(target) - 4, "binding extent")
        require(START + off + 4 + struct.unpack_from("<i", target, off)[0] == va,
                "linked destination changed")
    return result


def main():
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == SHA, "expected node #115")
    secs = sections(image)

    def read(va, length):
        s, = [s for s in secs if s["flags"] & 2 and s["type"] != 8
              and s["address"] <= va and va + length <= s["address"] + s["size"]]
        start = s["offset"] + va - s["address"]
        return image[start:start+length]

    _, frames, _ = fde_extents(image)
    for start, end in [(START, END), (0x4716F00, 0x4716FD3)]:
        frame, = [f for f in frames if f["start"] == start]
        require(frame["end"] == end and frame["section"] == ".text", "FDE changed")
    rela, = [s for s in secs if s["name"] == ".rela.dyn"]
    entries = struct.iter_unpack("<QQq", read(rela["address"], rela["size"]))
    require([(i, a) for slot, i, a in entries if slot == SLOT] == [(8, START)], "GOT binding")
    text, = [s for s in secs if s["name"] == ".text"]
    base = text["address"]
    code = read(base, text["size"])
    sites = [hex(base + m.start()) for m in re.finditer(b"\xff\x15", code)
             if base + m.end() + 4 + struct.unpack_from("<i", code, m.end())[0] == SLOT]
    obj = build()
    require(obj == build(), "two object builds differ")
    body, name, rels = extract(obj, read)
    target = read(START, END - START)
    result = validate(body, target, rels)
    for i in range(len(target)):
        changed = bytearray(target)
        changed[i] ^= 1
        try:
            validate(body, changed, rels)
        except ValueError:
            continue
        raise ValueError(f"surviving mutation at {i}")
    record = dict(target_sha256=SHA, start=START, end=END, target_hex=target.hex(),
                  target_body_sha256=sha(target), source=SOURCE, source_sha256=sha((ROOT / SOURCE).read_bytes()),
                  symbol=name, source_body_sha256=sha(body), relocations=rels, comparison=result,
                  got_slot=hex(SLOT), indirect_call_candidates=sites, rejected_bit_flips=len(target))
    files = {"rebuilt.hex": body.hex() + "\n", "records.json": json.dumps(record, indent=2) + "\n"}
    for filename, contents in files.items():
        path = HERE / filename
        if sys.argv[1:] == ["--write"]:
            path.write_text(contents)
        require(path.read_text() == contents, filename + " drift")
    print("RE-004 #115", SHA, "0x3c18260..0x3c18389")
    print(result)
    print("Two identical objects, 297 single-byte mutations rejected")


if __name__ == "__main__":
    main()
