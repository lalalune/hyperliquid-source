#!/usr/bin/env python3
"""Compare unlinked probe functions with node #115 and check every relocation destination.

  verify.py            check the committed bodies, records and registry windows
  verify.py --rebuild  also build the probe twice with Rust 1.95.0 and compare the objects
  verify.py --prepare  write bodies.bin and records.json from a build (before registration)
"""
import argparse
import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import packet_files  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SPEC = json.loads((HERE / "spec.json").read_text())
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def _strict_object_pairs_220_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Node:
    def __init__(self):
        self.data = TARGET.read_bytes()
        require(digest(self.data) == SHA, "target digest")
        self.sections = [s for s in sections(self.data) if s["address"] and s["name"] not in (".bss", ".tbss")]
        self.fdes = load_fdes(self.data)
        named = {s["name"]: s for s in self.sections}
        self.relative, self.symbolic = {}, {}
        rela, dynsym, dynstr = named[".rela.dyn"], named[".dynsym"], named[".dynstr"]
        for pos in range(rela["offset"], rela["offset"] + rela["size"], 24):
            off, info, add = struct.unpack_from("<QQq", self.data, pos)
            if info & 0xFFFFFFFF == 8:
                self.relative[off] = add
            else:
                name = struct.unpack_from("<I", self.data, dynsym["offset"] + 24 * (info >> 32))[0] + dynstr["offset"]
                self.symbolic[off] = self.data[name:self.data.index(b"\0", name)].decode()

    def where(self, va):
        return next((s for s in self.sections if s["address"] <= va < s["address"] + s["size"]), None)

    def read(self, va, n):
        s = self.where(va)
        require(s is not None, hex(va))
        pos = va - s["address"] + s["offset"]
        return self.data[pos:pos + n]


def objects(directory):
    """Yield every text function of every probe object with its relocations."""
    for path in sorted(glob.glob(f"{directory}/{SPEC['package']}-*.rcgu.o")):
        raw = Path(path).read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        shoff, = struct.unpack_from("<Q", raw, 0x28)
        count, names = struct.unpack_from("<HH", raw, 0x3C)
        heads = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + 64 * i) for i in range(count)]

        def text(table, off):
            start = heads[table][4] + off
            return raw[start:raw.index(b"\0", start)].decode()
        symtab = next((h for h in heads if h[1] == 2), None)
        if symtab is None:
            continue
        syms = [struct.unpack_from("<IBBHQQ", raw, symtab[4] + 24 * i) for i in range(symtab[5] // 24)]
        relas = {}
        for h in heads:
            if h[1] == 4:
                relas.setdefault(h[7], []).extend(
                    struct.unpack_from("<QQq", raw, h[4] + 24 * k) for k in range(h[5] // 24))
        own = path.count(".rcgu") == 1
        for s in syms:
            if s[1] & 15 != 2 or not s[5] or s[3] >= 0xFF00:
                continue
            at = heads[s[3]][4] + s[4]
            rows = []
            for off, info, add in sorted(relas.get(s[3], [])):
                if not s[4] <= off < s[4] + s[5]:
                    continue
                t = syms[info >> 32]
                section = heads[t[3]] if 0 < t[3] < 0xFF00 else None
                name = text(symtab[6], t[0]) or (text(names, section[0]) if section else "?")
                constant = None
                if section and section[1] == 1 and not section[2] & 4 and t[3] not in relas:
                    pos = section[4] + t[4] + add
                    constant = raw[pos:max(pos, min(pos + 72, section[4] + section[5]))]
                rows.append(dict(offset=off - s[4], kind=info & 0xFFFFFFFF, addend=add, symbol=name, constant=constant))
            yield own, text(symtab[6], s[0]), raw[at:at + s[5]], rows


def masked(data, rows):
    data = bytearray(data)
    for row in rows:
        n = 8 if row["kind"] == 1 else 4
        data[row["offset"]:row["offset"] + n] = bytes(n)
    return bytes(data)


def load_fdes(data):
    return {row["start"]: row["end"] for row in fde_extents(data)[1]}


def constant_length(body, offset):
    """Bytes of a constant read by the instruction that holds the field at offset."""
    insns = list(CS.disasm(body, 0))
    i = next(i for i, x in enumerate(insns) if x.address <= offset < x.address + x.size)
    if insns[i].mnemonic != "lea":
        size = re.search(r"(\w+) ptr \[rip", insns[i].op_str)[1]
        return {"xmmword": 16, "qword": 8, "dword": 4, "word": 2, "byte": 1}[size]
    for x in insns[i + 1:i + 4] + insns[max(0, i - 3):i][::-1]:
        m = re.match(r"(?:edx|ecx|r8d|r9d), (0x[0-9a-f]+|\d+)$", x.op_str)
        if x.mnemonic == "mov" and m:
            return int(m[1], 0)
    return None


def check_callee(node, func, symbol, functions):
    size = node.fdes[func] - func
    if symbol not in functions:
        return "callee not in probe objects"
    body, rows = functions[symbol]
    if len(body) == size and masked(body, rows) == masked(node.read(func, size), rows):
        return "callee body equal outside relocations"
    return f"callee differs: node {size} bytes, probe {len(body)}"


def bind(node, start, body, rows, functions):
    """Resolve each field of the linked copy and compare what it points at."""
    out = []
    insns = list(CS.disasm(body, 0))
    for row in rows:
        at = start + row["offset"]
        require(row["kind"] != 1, (hex(at), row["symbol"]))
        insn = next(x for x in insns if x.address <= row["offset"] < x.address + x.size)
        tail = insn.address + insn.size - row["offset"]
        dest = at + tail + struct.unpack("<i", node.read(at, 4))[0]
        section = node.where(dest)
        require(section is not None, hex(at))
        item = dict(offset=row["offset"], width=4, tail=tail, kind=row["kind"], addend=row["addend"],
                    symbol=row["symbol"], destination=hex(dest))
        func = None
        require(row["constant"] is not None or row["addend"] == -tail, (hex(at), "addend"))
        if section["name"] in (".got", ".got.plt"):
            require(row["kind"] in (9, 41, 42), (hex(at), "GOT field"))
            if dest in node.symbolic:
                require(node.symbolic[dest] == row["symbol"], (hex(at), node.symbolic[dest], row["symbol"]))
                item["check"] = "dynamic symbol name equal"
            else:
                func = node.relative[dest]
                item["got_pointee"] = hex(func)
        elif section["name"] == ".text":
            func = dest
        elif section["name"] == ".plt":
            item["check"] = "plt stub, symbol not compared"
        elif row["constant"] is None:
            item["check"] = "data with relocations, not compared"
        else:
            n = constant_length(body, row["offset"])
            if n is None:
                item["check"] = "constant of unknown length, not compared"
            else:
                mine = row["constant"][tail:tail + n]
                require(len(mine) == n and node.read(dest, n) == mine, (hex(at), mine, node.read(dest, n)))
                item["check"] = f"{n} constant bytes equal"
        if func is not None:
            require(func in node.fdes, (hex(at), "destination is not a function start"))
            item["check"] = check_callee(node, func, row["symbol"], functions)
        out.append(item)
    return out


def build(node):
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet"],
                       cwd=HERE / "probe", check=True, stderr=subprocess.DEVNULL,
                       env=dict(os.environ, RUSTFLAGS=SPEC["flags"], CARGO_TARGET_DIR=tmp))
        everything = list(objects(f"{tmp}/release/deps"))
    functions = {name: (body, rows) for _, name, body, rows in everything}
    own = [(name, body, rows) for mine, name, body, rows in everything if mine]
    bodies, records, seen = b"", [], {}
    for w in SPEC["windows"]:
        start, end = int(w["start"], 16), int(w["end"], 16)
        require(node.fdes.get(start) == end, (w["start"], "not an unwind extent"))
        target = node.read(start, end - start)
        hits = {}
        for name, body, rows in own:
            if w["symbol"] in name and len(body) == end - start and masked(body, rows) == masked(target, rows):
                hits.setdefault(body, (name, rows))
        require(len(hits) == 1, (w["start"], w["symbol"], len(hits)))
        (body, (name, rows)), = hits.items()
        fields = bind(node, start, body, rows, functions)
        result = bp.compare(body, target, fields)
        require(result["relocation_qualified"], (w["start"], result))
        if body not in seen:
            seen[body] = len(bodies)
            bodies += body
        records.append(dict(id=w["id"], start=start, end=end, symbol=name, source_offset=seen[body],
                            length=len(body), source_body_sha256=digest(body), target_body_sha256=digest(target),
                            raw_equal_bytes=result["raw_equal_bytes"], raw_equal=result["raw_equal"],
                            relocation_bytes=result["relocation_bytes"], relocations=fields))
    return bodies, dict(target_sha256=SHA, flags=SPEC["flags"], records=records)


def check_committed(node, bodies, doc):
    """Recheck committed evidence without a compiler, then try to break it."""
    require([(r["id"], hex(r["start"]), hex(r["end"])) for r in doc["records"]]
            == [(w["id"], w["start"], w["end"]) for w in SPEC["windows"]], "window list")
    rejected = 0
    for r in doc["records"]:
        start, size = r["start"], r["length"]
        body, target = bodies[r["source_offset"]:r["source_offset"] + size], node.read(start, size)
        require(node.fdes[start] == start + size and digest(body) == r["source_body_sha256"]
                and digest(target) == r["target_body_sha256"], r["start"])
        result = bp.compare(body, target, r["relocations"])
        require(result["relocation_qualified"] and result["raw_equal_bytes"] == r["raw_equal_bytes"], r["start"])
        fields = set()
        for f in r["relocations"]:
            fields.update(range(f["offset"], f["offset"] + 4))
            at = start + f["offset"]
            require(at + f["tail"] + struct.unpack("<i", node.read(at, 4))[0] == int(f["destination"], 16), hex(at))
        for i in set(range(0, size, SPEC.get("control_step", 1))) - fields:
            bad = bytearray(body)
            bad[i] ^= 1
            require(not bp.compare(bytes(bad), target, r["relocations"])["relocation_qualified"], "control accepted")
            rejected += 1
    return rejected


def summary(doc):
    rows = doc["records"]
    print(f"{len(rows)} windows, {sum(r['length'] for r in rows)} bytes, "
          f"{len({r['source_body_sha256'] for r in rows})} distinct bodies, "
          f"raw equal {sum(r['raw_equal_bytes'] for r in rows)} bytes, "
          f"relocation fields {sum(r['relocation_bytes'] for r in rows)} bytes, "
          f"whole windows raw equal {sum(r['raw_equal'] for r in rows)}")
    checks = {}
    for r in rows:
        print(f"  {r['start']:#x} {r['length']:5} raw {r['raw_equal_bytes']:5} fields {len(r['relocations']):3} {r['id']}")
        for f in r["relocations"]:
            key = re.sub(r"^\d+ constant", "constant", f["check"])
            checks[key] = checks.get(key, 0) + 1
            if key.startswith("callee differs"):
                print(f"      +{f['offset']:#x} -> {f.get('got_pointee', f['destination'])} {key}: {f['symbol'][:90]}")
    for key, n in sorted(checks.items(), key=lambda kv: -kv[1]):
        if not key.startswith("callee differs"):
            print(f"  {n:5} fields: {key}")


def check_registry(doc):
    windows = {w["id"]: w for w in bp.load_registry(ROOT)["windows"]}
    for r in doc["records"]:
        require(r["id"] in windows, (r["id"], "registry"))
        # A later packet may have filled the relocation fields; this one's row is then its history.
        w = packet_files.packet_row(windows[r["id"]], HERE.name)
        require(w["start"] == r["start"] and w["end"] == r["end"]
                and w["source"]["body_sha256"] == r["source_body_sha256"], (r["id"], "registry"))
    print(f"PASS {len(doc['records'])} registered windows agree with records.json")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--prepare", action="store_true")
    args = parser.parse_args()
    node = Node()
    print(HERE.name, SHA, "capstone", capstone.__version__)
    if args.prepare or args.rebuild:
        print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(), SPEC["flags"])
        bodies, doc = build(node)
        require((bodies, doc) == build(node), "two clean builds differ")
        print("two clean builds agree", digest(bodies))
        if args.prepare:
            (HERE / "bodies.bin").write_bytes(bodies)
            (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
        require(bodies == (HERE / "bodies.bin").read_bytes()
                and doc == json.loads((HERE / "records.json").read_text()), "committed evidence differs from the build")
    bodies, doc = (HERE / "bodies.bin").read_bytes(), json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_220_0034)
    summary(doc)
    print(f"rejected {check_committed(node, bodies, doc)} one-bit changes outside relocation fields")
    if not args.prepare:
        check_registry(doc)


if __name__ == "__main__":
    main()
