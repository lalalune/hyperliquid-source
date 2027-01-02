"""Rebuild visitor descriptions and verify PC32 literals without placement."""
import importlib.util
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SPEC = importlib.util.spec_from_file_location(
    "tag3", HERE.parent / "RE-001-node115-l1shared-high-tag3/verify.py")
tag3 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tag3)
from byte_progress import compare, digest, require
from elf_index import sections

VISITORS = {
    0x44dcb30: "nonce", 0x44dcc90: "user_nonce",
    0x4d9bee0: "main_agent", 0x4d9bfa0: "extra_agent", 0x4d9c040: "context",
    0x4d9c2f0: "nonce", 0x4d9c470: "agent_tracker", 0x4d9c650: "system_nonce",
    0x51ad740: "multisig_tracker", 0x51ada20: "multisig_signers",
    0x51add50: "hyperliquidity", 0x53d5c50: "decibps", 0x53d6250: "fp_decimal",
    0x5b08df0: "nonce_set", 0x5b09290: "user_nonce",
}
COMMAND = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Clto=thin",
           "-Ccodegen-units=1", "-Coverflow-checks=yes", "-Clink-arg=-Wl,--emit-relocs",
           "-Csave-temps", "probe.rs"]
FIELD = dict(offset=14, width=4, kind=2, addend=-4)


def literal_va(body, start, text):
    require(len(body) == 25 and body[11:14] == bytes.fromhex("488d35"), "RIP lea")
    require(body[18:] == b"\xba" + struct.pack("<I", len(text)) + b"\xff\xe0", "length or tail")
    return start + 18 + struct.unpack_from("<i", body, 14)[0]


def validate(source, body, text, literal, field):
    require(field == FIELD and source[14:18] == bytes(4), "object PC32")
    require(literal == text, "wrong literal")
    result = compare(source, body, [field])
    require(result["relocation_qualified"], "code mismatch")
    return result


def unlinked(data, name, text):
    secs = sections(data)
    by_name = {}
    for s in secs:
        require(s["name"] not in by_name, "duplicate section " + s["name"])
        by_name[s["name"]] = s

    def read(sec):
        return data[sec["offset"]:sec["offset"] + sec["size"]]

    body = read(by_name[".text." + name])
    off, info, addend = struct.unpack("<QQq", read(by_name[".rela.text." + name]))
    field = dict(offset=off, width=4, kind=info & 0xffffffff, addend=addend)
    require(field == FIELD, "expected exactly one PC32 at +14")
    _, _, _, index, value, _ = struct.unpack_from("<IBBHQQ", read(by_name[".symtab"]), (info >> 32)*24)
    sec = secs[index]
    require(sec["name"].startswith(".rodata"), "object literal section")
    require(read(sec)[value:value+len(text)] == text, "object literal")
    require(literal_va(body, 0, text) == 18, "unlinked field")
    return body


def build(node):
    with tempfile.TemporaryDirectory() as d:
        shutil.copyfile(HERE / "probe.rs", Path(d) / "probe.rs")
        subprocess.run(COMMAND, cwd=d, check=True)
        obj, = Path(d).glob("probe.probe.*.rcgu.o")
        data = obj.read_bytes()
        elf = tag3.Image(Path(d) / "probe")
    descriptions = dict(re.findall(rb'(\w+) => "([^"]+)"', (HERE / "probe.rs").read_bytes()))
    output = bytearray()
    records = []
    for va, name in VISITORS.items():
        text = descriptions[name.encode()]
        source = unlinked(data, name, text)
        pc, = [int(a, 16) for a, n, _, sym in elf.names if name == sym and int(n, 16) == 25]
        linked = elf.function(pc, 25)
        rel, = elf.fields(pc, 25)
        require((rel["offset"], rel["kind"]) == (14, 2), "linked PC32")
        probe_va = literal_va(linked, pc, text)
        require(probe_va == rel["symbol_va"] + rel["addend"] + 4, "linked expression")
        validate(source, linked, text, elf.read(".rodata", probe_va, len(text)), FIELD)
        body = node.function(va, 25)
        dest = literal_va(body, va, text)
        literal = node.read(".rodata", dest, len(text))
        result = validate(source, body, text, literal, FIELD)
        records.append(dict(start=va, end=va+25, source_offset=len(output),
                            source_body_sha256=digest(source), target_body_sha256=digest(body),
                            symbol=name, text=text.decode(), relocations=[FIELD], target_literal=dest,
                            linked_start=pc, linked_hex=linked.hex(), linked_literal=probe_va,
                            linked_relocation=rel, comparison=result))
        output.extend(source)
    return bytes(output), dict(target_sha256=tag3.SHA, source_sha256=digest((HERE/"probe.rs").read_bytes()),
                               records=records)


def controls(node, bodies, records):
    count = 0
    for r in records:
        i = r["source_offset"]
        source = bodies[i:i+25]
        target = node.function(r["start"], 25)
        text = r["text"].encode()
        literal = node.read(".rodata", r["target_literal"], len(text))
        changed = bytearray(target)
        changed[14] ^= 1
        redirected = literal_va(changed, r["start"], text)
        for code, value, field in [
            (changed, node.read(".rodata", redirected, len(text)), FIELD),
            (bytes([target[0]^1])+target[1:], literal, FIELD),
            (target, literal[1:]+b"!", FIELD),
            (target, literal, dict(FIELD, kind=4)),
            (target, literal, dict(FIELD, offset=15)),
        ]:
            try:
                validate(source, code, text, value, field)
            except ValueError:
                count += 1
            else:
                raise ValueError("mutation survived")
    return count


if __name__ == "__main__":
    rust = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    require(rust == "rustc 1.95.0 (59807616e 2026-04-14)", rust)
    print(HERE.name, tag3.SHA, rust)
    print(" ".join(COMMAND))
    node = tag3.Image(tag3.NODE, True)
    a, b = build(node), build(node)
    require(a == b, "two-build drift")
    bodies, data = a
    data["rejected"] = controls(node, bodies, data["records"])
    print("two builds agree", digest(bodies), "rejected", data["rejected"])
    for r in data["records"]:
        print(hex(r["start"]), r["symbol"], hex(r["target_literal"]), hex(r["linked_literal"]),
              r["comparison"]["raw_equal_bytes"], "raw", r["comparison"]["equal_non_relocation_bytes"], "outside PC32")
    for filename, payload in [("records.json", (json.dumps(data, indent=2)+"\n").encode()),
                              ("bodies.bin", bodies)]:
        path = HERE / filename
        if sys.argv[1:] == ["--write"]:
            path.write_bytes(payload)
        else:
            require(path.read_bytes() == payload, filename + " drift")
