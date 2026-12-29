"""Static RE-005 #3912 comparison. Run with python3 -B from repository root."""
import hashlib
import json
import re
import struct
import sys
from bisect import bisect_right
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, x86_const as x86
from elftools.elf.elffile import ELFFile

from build import build, labels, names, packet, work

digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
relro = ".data.rel.ro"


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Image:
    def __init__(self, path):
        self.elf = ELFFile(path.open("rb"))
        self.sections = {}
        for name in (relro, ".rodata", ".text"):
            s = self.elf.get_section_by_name(name)
            self.sections[name] = (s["sh_addr"], s.data())
        self.rels = {}
        for addr, info, dest in struct.iter_unpack("<QQq", self.elf.get_section_by_name(".rela.dyn").data()):
            assert addr not in self.rels
            self.rels[addr] = (info, dest)

    def read(self, name, addr, n):
        base, data = self.sections[name]
        assert base <= addr <= base + len(data) - n
        return data[addr-base:addr-base+n]

    def table(self, va):
        slots = [(i, self.rels[va+i]) for i in range(32) if va+i in self.rels]
        assert len(slots) == 1 and slots[0][0] == 24 and slots[0][1][0] == 8
        return self.read(relro, va, 32), slots[0][1][1]

    def method(self, addr):
        code = self.read(".text", addr, 25)
        ops = list(md.disasm(code, addr))
        assert [i.mnemonic for i in ops] == ["mov", "mov", "mov", "lea", "mov", "jmp"]
        lea, length = ops[3:5]
        assert lea.operands[1].mem.base == x86.X86_REG_RIP
        assert lea.address + lea.disp_offset == addr+14 and lea.disp_size == 4
        assert length.reg_name(length.operands[0].reg) == "edx"
        literal = lea.address + lea.size + lea.disp
        return code, literal, self.read(".rodata", literal, length.operands[1].imm)


def references(node, tables, ends):
    # Prefilter the LEAs, then require instruction boundaries from the FDE start.
    base, data = node.sections[".text"]
    starts = sorted(ends)
    refs = {}
    for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", data):
        p = base + m.start()
        va = p + 7 + struct.unpack_from("<i", data, m.start()+3)[0]
        if va not in tables or va in refs:
            continue
        start = starts[bisect_right(starts, p)-1]
        if p+7 > ends[start]:
            continue
        body = node.read(".text", start, p+7-start)
        if any(a == p and n == 7 and op == "lea" for a,n,op,_ in md.disasm_lite(body, start)):
            refs[va] = [start, p]
    return refs


def mapped(code, method, literal):
    return code[:14] + struct.pack("<i", literal-method-18) + code[18:]


def same(raw, code, text, candidate, addr, slot):
    other, ptr = candidate
    body, lit, desc = slot
    return (raw == other and ptr == addr and text == desc
            and mapped(code, addr, lit) == body)


def main():
    path = Path("artifacts/node/115/hl-node")
    assert sha(path.read_bytes()) == digest
    node = Image(path)
    ours = Image(build())
    symbols = {s["st_value"] for s in ours.elf.get_section_by_name(".symtab").iter_symbols()
               if "serde_core..de..Expected" in s.name and s["st_size"] == 25
               and s["st_info"]["type"] == "STT_FUNC"}
    probes = {}
    for off, (_, method) in ours.rels.items():
        if method in symbols:
            raw, _ = ours.table(off-24)
            code, lit, desc = ours.method(method)
            assert struct.unpack("<4Q", raw) == (0, 0, 1, 0)
            probes[desc.decode()] = (raw, code, off-24, method, lit)
    assert sorted(probes) == names and len(names) == 98
    ends = {}
    for line in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        start, end, _, section, *_ = line.split("\t")
        if section == ".text":
            ends[int(start, 16)] = int(end, 16)
    tables = {off-24: dest for off, (_, dest) in node.rels.items() if dest in labels}
    refs = references(node, tables, ends)
    print("tables", len(tables), "refs", len(refs), "methods", len(set(tables.values())))
    assert len(tables) == len(refs) == 381 and set(tables.values()) == labels.keys()
    if "--unregistered" in sys.argv:
        starts = sorted(tables)
        assert all(a+32 <= b for a,b in zip(starts, starts[1:]))
        for root in ("research/byte-windows.json", "research/data-windows.json"):
            registry = json.loads(Path(root).read_bytes())
            for file in [root, *registry["shards"]]:
                for row in json.loads(Path(file).read_bytes()).get("data_windows", []):
                    if row["target"] == "node115":
                        a = row["address"]
                        i = bisect_right(starts, a+row["size"]-1)
                        assert not i or starts[i-1]+32 <= a, row["id"]
        print("no overlaps in either registry or within candidates")
    output = bytearray()
    records, rows = [], []
    adjacent = 0
    for va, addr in sorted(tables.items()):
        name = labels[addr]
        text = name.encode()
        raw, code, src, fn, literal = probes[name]
        assert ends[addr] == addr+25
        target = node.table(va)
        slot = node.method(addr)
        assert same(raw, code, text, target, addr, slot)
        # Redirect to an actual adjacent vtable, even though the file words agree.
        if va+32 in tables and labels[tables[va+32]] != name:
            wrong = node.table(va+32)
            assert wrong[0] == raw
            assert not same(raw, code, text, wrong, wrong[1], node.method(wrong[1]))
            adjacent += 1
        # One shifted RELATIVE pointer, one shifted literal pointer, one layout bit.
        assert not same(raw, code, text, (raw, addr+1), addr, slot)
        body, dest, desc = slot
        altered = (mapped(body, addr, dest+1), dest+1, node.read(".rodata", dest+1, len(desc)))
        assert not same(raw, code, text, target, addr, altered)
        damaged = bytearray(raw)
        damaged[16] ^= 1
        assert not same(raw, code, text, (damaged, addr), addr, slot)
        i = len(records)
        records.append(dict(address=va, xref_fde_and_lea=refs[va], description=name,
                            source_table_method_literal=[src, fn, literal],
                            node_literal=dest, node_method_hex=body.hex(), source_method_hex=code.hex(),
                            relocations=[dict(offset=24, width=8, kind=8, addend=addr)]))
        rows.append(dict(id=f"node115-wire-expected-{va:x}", target="node115", component="action-wire",
                         label=f"Expected vtable for {name} ({va:#x})", section=relro,
                         address=va, size=32, target_body_sha256=sha(target[0]),
                         source=dict(path=str(packet/"vtables.bin"), encoding="binary", offset=len(output),
                                     length=32, body_sha256=sha(raw)),
                         source_kind="rustc 1.95.0 serde_core 1.0.229 linked Expected table",
                         boundary_basis="Complete Rust unit visitor vtable with one relocated fmt method",
                         evidence=str(packet/"records.json"),
                         relocations=dict(path=str(packet/"records.json"), pointer=["tables", i, "relocations"])))
        output.extend(raw)
    assert adjacent > 0
    print("adjacent rejected", adjacent, "slot+1, literal+1, align bit rejected each", len(rows))
    print("vtable bytes", len(output), sha(output), "distinct descriptions", len(probes))
    (work/"vtables.bin").write_bytes(output)
    for filename, data in [("records.json", dict(target_sha256=digest, tables=records)),
                           ("candidates.json", dict(schema_version=1, windows=[], data_windows=rows))]:
        (work/filename).write_text(json.dumps(data, indent=1)+"\n", encoding="utf-8")
    for filename in ("vtables.bin", "records.json", "candidates.json"):
        assert (packet/filename).read_bytes() == (work/filename).read_bytes(), filename


if __name__ == "__main__":
    main()
