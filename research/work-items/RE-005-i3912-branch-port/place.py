#!/usr/bin/env python3
"""Place the relocation fields of the ported #3912 compiler bodies at their node #115 addresses.

Input: the unplaced rustc bodies and ELF relocation lists of the packets named in specs.json.
For every relocation field the four displacement bytes are taken from node #115 (the owner's
2026-12-17 decision); nothing outside the recorded fields is taken from the target. Each filled
field is then audited: it must be the displacement of one decoded instruction whose form suits the
ELF type, and its destination must be a function start, an import, a GOT slot or allocated data.

  place.py --check   recompute everything and compare with the stored files (default)
  place.py --write   store placed.bin and records.json
"""
import collections
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone
from capstone import x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

NODE = ROOT / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PC32, PLT32, GOTPCREL, GOTTPOFF = 2, 4, 9, 22
DATA = (".rodata", ".data.rel.ro", ".data", ".bss", ".tdata")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Node:
    def __init__(self, path=NODE):
        self.raw = path.read_bytes()
        require(digest(self.raw) == SHA256, "another node binary")
        raw = self.raw
        table, = struct.unpack_from("<Q", raw, 40)
        size, count, names = struct.unpack_from("<HHH", raw, 58)
        rows = [struct.unpack_from("<IIQQQQIIQQ", raw, table + i * size) for i in range(count)]
        strings = rows[names][4]
        text = lambda at: raw[at:raw.index(b"\0", at)].decode()
        self.sections = {text(strings + r[0]): (r[3], r[4], r[5], r[1]) for r in rows}
        _, symbols, _, _ = self.sections[".dynsym"]
        _, dynstr, _, _ = self.sections[".dynstr"]
        self.dynamic = {}
        for part in (".rela.dyn", ".rela.plt"):
            if part not in self.sections:
                continue
            _, at, length, _ = self.sections[part]
            for pos in range(at, at + length, 24):
                slot, info, addend = struct.unpack_from("<QQq", raw, pos)
                kind = info & 0xffffffff
                if kind == 8:
                    self.dynamic[slot] = addend
                elif info >> 32:
                    name, = struct.unpack_from("<I", raw, symbols + 24 * (info >> 32))
                    self.dynamic[slot] = text(dynstr + name)
        self.starts = self.frames()

    def frames(self):
        """Function ranges from the .eh_frame_hdr search table and each FDE."""
        base, at, _, _ = self.sections[".eh_frame_hdr"]
        require(self.raw[at:at + 4] == b"\x01\x1b\x03\x3b", ".eh_frame_hdr encodings")
        frame, frame_at, _, _ = self.sections[".eh_frame"]
        count, = struct.unpack_from("<I", self.raw, at + 8)
        out = {}
        for start, fde in struct.iter_unpack("<ii", self.raw[at + 12:at + 12 + 8 * count]):
            length, = struct.unpack_from("<I", self.raw, frame_at + base + fde - frame + 12)
            out[base + start] = base + start + length
        return out

    def section(self, address):
        for name, (start, _, size, _) in self.sections.items():
            if start and start <= address < start + size:
                return name
        return None

    def read(self, address, size):
        start, at, _, kind = self.sections[self.section(address)]
        require(kind != 8, "zero-fill section has no file bytes")
        return self.raw[at + address - start:at + address - start + size]


DECODER = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
DECODER.detail = True


def operands(code, address):
    """Displacement and immediate positions of every instruction of one body."""
    out, cursor = {}, address
    for ins in DECODER.disasm(code, address):
        require(ins.address == cursor, "decoder gap")
        cursor += ins.size
        at = ins.address - address
        if ins.disp_size == 4:
            memory = [o.mem for o in ins.operands if o.type == x86.X86_OP_MEM]
            if any(m.base == x86.X86_REG_RIP for m in memory):
                out[at + ins.disp_offset] = ("rip", ins.mnemonic, ins.address + ins.size)
            else:
                out[at + ins.disp_offset] = ("disp", ins.mnemonic, ins.address + ins.size)
        if ins.imm_size == 4:
            branch = ins.group(capstone.CS_GRP_CALL) or ins.group(capstone.CS_GRP_JUMP)
            out[at + ins.imm_offset] = ("branch" if branch else "imm", ins.mnemonic, ins.address + ins.size)
    require(cursor == address + len(code), "incomplete disassembly")
    return out


def audit(node, spec, body, field, sites):
    """Classify the destination of one filled field."""
    pos, kind = field["offset"], field["kind"]
    require(pos in sites, f"{spec['start']:#x}+{pos:#x}: field is not an instruction operand")
    form, op, after = sites[pos]
    value, = struct.unpack_from("<i", body, pos)
    if kind == GOTTPOFF:
        require(form in ("disp", "imm"), "relaxed TLS operand form")
        return dict(form=form, op=op, to="tls", tls_offset=value)
    require(form in ("rip", "branch"), f"{spec['start']:#x}+{pos:#x}: not PC-relative")
    # The value the linker stored is S + A - P. Recover the symbol address from the ELF addend.
    destination = spec["start"] + pos + value - field["addend"]
    row = dict(form=form, op=op, destination=destination)
    where = node.section(destination)
    if kind == GOTPCREL:
        require(form == "rip" and where in (".got", ".got.plt") and destination in node.dynamic,
                f"{spec['start']:#x}+{pos:#x}: no dynamic GOT slot at {destination:#x}")
        value = node.dynamic[destination]
        row.update(to="got", resolved=value)
        if type(value) is int and node.section(value) == ".text":
            require(value in node.starts, "GOT slot does not hold a function start")
    elif where == ".text":
        require(kind == PLT32 or form == "rip", "text destination of a data relocation")
        require(destination in node.starts, f"{destination:#x} is not a function start")
        row["to"] = "text"
    elif where in (".plt", ".plt.got", ".plt.sec", ".iplt"):
        require(kind == PLT32 and form == "branch", "PLT operand form")
        entry = node.read(destination, 6)
        slot = destination + 6 + struct.unpack_from("<i", entry, 2)[0]
        require(entry[:2] == b"\xff\x25" and type(node.dynamic.get(slot)) is str, "not a PLT entry of an import")
        row.update(to="plt", resolved=node.dynamic[slot])
    else:
        require(where in DATA and kind == PC32 and form == "rip",
                f"{spec['start']:#x}+{pos:#x}: destination {destination:#x} in {where}")
        row.update(to="data", section=where)
    return row


def place(node, spec, data, fields):
    """Fill the recorded fields of one compiler body and compare the whole function."""
    start, end = spec["start"], spec["end"]
    require(node.starts.get(start) == end, f"{start:#x}: not one complete FDE")
    target = node.read(start, end - start)
    require(digest(target) == spec["target_body_sha256"], "target digest")
    before = byte_progress.compare(data, target, fields)
    require(before["relocation_qualified"], f"{start:#x}: a byte outside the relocation fields differs")
    body = bytearray(data)
    for field in fields:
        pos = field["offset"]
        require(field.get("width", 4) == 4 and not any(data[pos:pos + 4]), "field is not zero-filled in the object")
        if field["kind"] == GOTTPOFF:
            # Initial-exec to local-exec rewrite, already accepted by byte_progress.compare.
            for at in byte_progress.relaxation_bytes(data, target, pos, 22, field["relaxation"]):
                body[at] = target[at]
        body[pos:pos + 4] = target[pos:pos + 4]
    body = bytes(body)
    require(body == target, f"{start:#x}: placed body differs")
    sites = operands(body, start)
    rows = []
    for field in sorted(fields, key=lambda f: f["offset"]):
        row = {k: field[k] for k in ("offset", "kind", "addend")}
        rows.append({**row, **audit(node, spec, body, field, sites)})
    recorded = {f["offset"] for f in fields}
    # Conversely, no PC-relative reference to another function or to data may lack a relocation.
    for pos, (form, op, after) in sites.items():
        if form in ("rip", "branch") and pos not in recorded:
            goal = after + struct.unpack_from("<i", body, pos)[0]
            require(start <= goal < end, f"{start:#x}+{pos:#x}: unrecorded reference to {goal:#x}")
    return body, before, rows


def load(spec, cache):
    source = spec["object"]
    raw = (ROOT / source["path"]).read_bytes()
    if source["encoding"] == "hex":
        raw = bytes.fromhex(raw.decode("ascii"))
    data = raw[source["offset"]:source["offset"] + source["length"]]
    require(digest(data) == source["body_sha256"], "object body digest")
    reference = spec["object_relocations"]
    if reference["path"] not in cache:
        cache[reference["path"]] = json.loads((ROOT / reference["path"]).read_text())
    fields = cache[reference["path"]]
    for key in reference["pointer"]:
        fields = fields[key]
    return data, fields


def build(node):
    specs = json.loads((HERE / "specs.json").read_text())["windows"]
    placed, records, cache = bytearray(), [], {}
    for spec in specs:
        data, fields = load(spec, cache)
        body, before, rows = place(node, spec, data, fields)
        records.append(dict(
            start=spec["start"], end=spec["end"], component=spec["component"], label=spec["label"],
            object_path=spec["object"]["path"], object_offset=spec["object"]["offset"],
            object_body_sha256=spec["object"]["body_sha256"], placed_offset=len(placed),
            placed_body_sha256=digest(body), bytes=len(body),
            object_raw_equal_bytes=before["raw_equal_bytes"], object_field_bytes=before["relocation_bytes"],
            object_equal_bytes_outside_fields=before["equal_non_relocation_bytes"], fields=rows))
        placed += body
    return bytes(placed), dict(target_sha256=SHA256, records=records)


def encode(document):
    head = json.dumps({k: v for k, v in document.items() if k != "records"}, sort_keys=True)[1:-1]
    rows = []
    for record in document["records"]:
        fields = ",\n   ".join(json.dumps(f, sort_keys=True) for f in record["fields"])
        rest = json.dumps({k: v for k, v in record.items() if k != "fields"}, sort_keys=True)[1:-1]
        rows.append("{" + rest + ',\n  "fields": [\n   ' + fields + "]}")
    return "{" + head + ', "records": [\n ' + ",\n ".join(rows) + "]}\n"


def main(argv):
    require(argv in ([], ["--check"], ["--write"]), __doc__)
    node = Node()
    placed, document = build(node)
    text = encode(document)
    if argv == ["--write"]:
        (HERE / "placed.bin").write_bytes(placed)
        (HERE / "records.json").write_text(text)
    require((HERE / "placed.bin").read_bytes() == placed, "placed.bin differs")
    require((HERE / "records.json").read_text() == text, "records.json differs")
    total = collections.Counter()
    for r in document["records"]:
        kinds = collections.Counter(f["to"] for f in r["fields"])
        total.update(kinds)
        print(f"{r['start']:#x} {r['component']} {r['bytes']} bytes: object {r['object_raw_equal_bytes']} raw, "
              f"{r['object_equal_bytes_outside_fields']}/{r['bytes'] - r['object_field_bytes']} outside "
              f"{len(r['fields'])} fields; placed {r['bytes']}/{r['bytes']}; {dict(sorted(kinds.items()))}")
    print(f"{len(document['records'])} functions, {len(placed)} bytes placed, fields {dict(sorted(total.items()))}")


if __name__ == "__main__":
    main(sys.argv[1:])
