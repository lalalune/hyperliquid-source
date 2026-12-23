"""Replay the paired REVM std candidates at their complete #115 FDEs. Static only."""
import hashlib
import json
import mmap
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET = "research/work-items/RE-002-i11390-pair23-B-revm-std"
OLD = Path("research/work-items/RE-002-i3929-harness-same-extent-wave2")
ENTRY, INIT = 0x29aef60, 0x22f3160
# Object field offset -> expected target effective address, or signed TLS displacement.
# Observed operands are checked separately from the unplaced object comparison.
REFS = {
    ENTRY: {51: 0x64e6c78, 103: 0x4585a0, 115: 0x4585b0, 152: -1400, 175: -1400,
            201: 0x64dfa78, 314: 0x6441bd8, 326: 0x6441bc8, 581: 0x450790,
            663: 0x64e6c78, 668: 0x22f39c5, 694: 0x64e22e8, 748: 0x64e4fa8,
            756: 0x63f0a50, 762: 0x64df4c0},
    INIT: {35: 0x642cd68, 46: 0x4376fd, 87: 0x4585b0, 99: 0x4585a0,
           268: 0x64df480, 375: 0x642d640, 381: 0x64df830, 404: 0x22f38ea,
           425: 0x64df490, 478: 0x5eb26c, 485: 0x642de88, 496: 0x64df6b8,
           504: 0x64df4c0, 517: 0x2312bb0, 525: 0x63f0a50, 531: 0x64df4c0},
}
SLOTS = {
    0x64e6c78: 0x64fdfc0, 0x64dfa78: 0x64ffe90, 0x64e22e8: 0x1770b40,
    0x64e4fa8: 0x5bde820, 0x64df4c0: 0x1680cab, 0x64df480: 0x6355830,
    0x64df830: 0x1680c10, 0x64df490: 0x141e251, 0x64df6b8: 0x1680e80,
    0x64df9f0: 0x5c87d50, 0x642d5b8: 0x22f9380, 0x642d5c0: INIT,
    0x6441bc8: 0x450150, 0x642cd68: 0x231e0f0, 0x642cd70: 0x161be20,
    0x642cd78: 0x161bd80, 0x642cd80: 0x231e110, 0x642cd88: 0x231e0e0,
}
EXPECTED = {
    ENTRY: (0x29af25e, 0x116123c, 0x248b30),
    INIT: (0x22f3377, 0x10efc24, 0x20c460),
}
KEEP = set(EXPECTED) | {0x2950340, 0x22f9380, 0x22f39c5, 0x22f38ea, 0x2312bb0}
DIS = Cs(CS_ARCH_X86, CS_MODE_64)
DIS.detail = True


def sha(b):
    return hashlib.sha256(b).hexdigest()


def extract(directory):
    result = {}
    for path in sorted(directory.glob("entry.entry.*.rcgu.o")):
        with path.open("rb") as f:
            elf = ELFFile(f)
            assert elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL"
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                if "10or_default" in sym.name:
                    start = ENTRY
                elif "15call_once_force" in sym.name and sym["st_size"] > 400:
                    start = INIT
                else:
                    continue
                if sym["st_size"] == 0:
                    continue
                section = elf.get_section(sym["st_shndx"])
                body = section.data()
                assert start not in result and len(body) == sym["st_size"] and sym["st_value"] == 0
                lsda = elf.get_section_by_name(".gcc_except_table." + sym.name).data()
                fields, symbols = [], []
                for r in elf.get_section_by_name(".rela" + section.name).iter_relocations():
                    ref = table.get_symbol(r["r_info_sym"])
                    kind, off = r["r_info_type"], r["r_offset"]
                    assert kind in (2, 4, 9, 23) and body[off:off+4] == bytes(4)
                    fields.append(dict(offset=off, width=4, kind=kind, addend=r["r_addend"]))
                    symbols.append(ref.name or elf.get_section(ref["st_shndx"]).name)
                result[start] = (body, fields, symbols, lsda, sym.name)
    assert result.keys() == EXPECTED.keys()
    return result


def compare(start, target, source, fields):
    assert len(target) == len(source) == EXPECTED[start][0] - start
    masked = set()
    refs = {}
    for field in fields:
        pos = field["offset"]
        assert field["width"] == 4 and pos not in refs
        value, = struct.unpack_from("<i", target, pos)
        # SHUFPD has an imm8 after the PC-relative displacement.
        if field["kind"] != 23:
            value += start + pos + 4 + (pos == 581)
        refs[pos] = value
        masked.update(range(pos, pos + 4))
    assert refs == REFS[start] and len(masked) == 4 * len(fields)
    diff = [i for i, (a, b) in enumerate(zip(target, source)) if a != b]
    rem = [i for i in diff if i not in masked]
    return dict(raw_equal_bytes=len(source)-len(diff), raw_difference_offsets=diff,
                equal_non_relocation_bytes=len(source)-len(masked)-len(rem),
                non_relocation_bytes=len(source)-len(masked),
                non_relocation_difference_offsets=rem, relocation_qualified=not rem,
                differing_non_relocation_bytes=[[i, target[i], source[i]] for i in rem])


def flip(b, i):
    return b[:i] + bytes([b[i] ^ 1]) + b[i+1:]


def main():
    if not __debug__:
        raise RuntimeError("Assertions must be enabled")
    if len(sys.argv) != 3:
        raise SystemExit("usage: replay.py OBJECT_DIRECTORY OUTPUT_DIRECTORY")
    builds = extract(Path(sys.argv[1]))
    out = Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    f = open("artifacts/node/115/hl-node", "rb")
    elf = ELFFile(f)
    node = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    assert sha(node) == SHA
    seg = [(s["p_vaddr"], s["p_vaddr"] + s["p_filesz"], s["p_vaddr"]-s["p_offset"])
           for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]

    def read(va, n):
        i = va - next(delta for lo, hi, delta in seg if lo <= va and va+n <= hi)
        return node[i:i+n]

    slots = {addr: val for addr, typ, val in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data()) if typ == 8}
    assert all(slots[k] == v for k, v in SLOTS.items())
    assert read(0x642d5a0, 24) == struct.pack("<QQQ", 0, 8, 8)
    assert read(0x6441bc8, 32) == bytes(32) and read(0x450150, 16) == b"\xff"*16
    assert read(0x450790, 16) == bytes(8)+b"\xff"*8 and read(0x4376fd, 1) == b"\0"
    assert read(0x4585a0, 32).hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    fdes = {}
    for line in open("work/index/node-115-fde.tsv"):
        if line.startswith("0x"):
            a, end, _, _, addr, _, lsda, _ = line.split("\t")
            a = int(a, 16)
            if a not in KEEP:
                continue
            addr, end = int(addr, 16), int(end, 16)
            n, cie, disp, size = struct.unpack("<IIiI", read(addr, 16))
            assert addr+8+disp == a and a+size == end
            fdes[a] = (end, addr, int(lsda, 16) if lsda else None)
    assert fdes.keys() == KEEP
    edges = []
    for a, (end, _, _) in fdes.items():
        instructions = list(DIS.disasm(read(a, end-a), a))
        assert instructions[-1].address + instructions[-1].size == end
        for ins in instructions:
            if ins.address in (0x295088e, 0x2950bdb, 0x29af1fb, 0x22f938b,
                               0x22f39ee, 0x22f39ff, 0x22f32f3, 0x22f3364):
                dst = ins.address + ins.size + struct.unpack("<i", ins.bytes[-4:])[0]
                edges.append([hex(a), hex(ins.address), ins.bytes.hex(), ins.mnemonic, hex(dst)])
    assert {int(site, 16): int(dst, 16) for _, site, _, _, dst in edges} == {
        0x295088e: ENTRY, 0x2950bdb: ENTRY, 0x29af1fb: 0x22f39c5,
        0x22f938b: INIT, 0x22f39ee: 0x642d5a0, 0x22f39ff: 0x64df9f0,
        0x22f32f3: 0x22f38ea, 0x22f3364: 0x2312bb0}
    assert read(0x29508e2, 8) == bytes.fromhex("41 c6 86 80 00 00 00 00")
    assert read(0x2950ca0, 8) == bytes.fromhex("41 80 ba 80 00 00 00 02")
    assert read(0x2950d02, 7) == bytes.fromhex("41 88 9a 80 00 00 00")
    sys.path.insert(0, str(Path("tools").resolve()))
    import byte_progress
    old = {r["start"]: r for r in json.loads((OLD/"census.json").read_text())["records"]}
    blob = (OLD/"bodies.bin").read_bytes()
    records, bodies = [], b""
    print("RE-002-i11390-pair23-B-revm-std Linux x86-64 #115", SHA)
    for start in (ENTRY, INIT):
        end, addr, lsda_va = fdes[start]
        assert fdes[start] == EXPECTED[start]
        target = read(start, end-start)
        body, fields, symbols, lsda, name = builds[start]
        assert len(lsda) == (36 if start == ENTRY else 48)
        assert read(lsda_va, len(lsda)) == lsda
        prior = old[start]
        i = prior["source_offset"]
        original = blob[i:i+len(target)]
        assert sha(original) == prior["source_body_sha256"] and sha(target) == prior["target_body_sha256"]
        before = compare(start, target, original, prior["relocations"])
        after = compare(start, target, body, fields)
        checked = byte_progress.compare(body, target, fields)
        assert all(checked[k] == after[k] for k in checked.keys() & after.keys())
        assert after["non_relocation_difference_offsets"] == (
            [] if start == ENTRY else [*range(236, 247), 248, *range(253, 261)])
        for i in range(len(target)):
            try:
                changed = compare(start, flip(target, i), body, fields)
            except AssertionError:
                continue
            assert changed != after
        for i in range(len(lsda)):
            assert read(lsda_va, len(lsda)) != flip(lsda, i)
        print(hex(start), "raw", before["raw_equal_bytes"], "->", after["raw_equal_bytes"], "/", len(target),
              "outside relocations", before["equal_non_relocation_bytes"], "->", after["equal_non_relocation_bytes"],
              "/", after["non_relocation_bytes"], "LSDA equal", len(lsda), "mutation controls", len(target)+len(lsda))
        records.append(dict(start=start, end=end, fde_va=hex(addr), lsda_va=hex(lsda_va),
                            target_body_sha256=sha(target), source_symbol=name,
                            source_offset=len(bodies), source_body_sha256=sha(body),
                            relocations=fields, symbols=symbols, lsda=lsda.hex(),
                            target_referents={str(i): hex(d) for i, d in REFS[start].items()},
                            old_id=prior["id"], before=before, after=after))
        bodies += body
    r = records[0]
    candidate = dict(id=r["old_id"], component="foundation", dependency="rust-std", target="node115",
                     label="std Entry<Address, DbAccount>::or_default (REVM 41.0.0 model, 0x29aef60)",
                     start=ENTRY, end=r["end"], target_body_sha256=r["target_body_sha256"],
                     source=dict(path=PACKET+"/bodies.bin", encoding="binary", offset=0, length=766,
                                 body_sha256=r["source_body_sha256"]),
                     source_kind="Rust 1.95.0 unlinked ThinLTO object from public REVM 41.0.0 probe",
                     boundary_basis="Complete .eh_frame FDE 0x116123c, two direct calls and complete equal-length rustc symbol",
                     evidence=PACKET+"/records.json",
                     relocations=dict(path=PACKET+"/records.json", pointer=["records", 0, "relocations"]))
    evidence = dict(target_sha256=SHA, bodies_sha256=sha(bodies), records=records,
                    edges=sorted(edges), relative={hex(k): hex(v) for k, v in SLOTS.items()})
    (out/"bodies.bin").write_bytes(bodies)
    for key, data in (("candidate", candidate), ("records", evidence)):
        (out/(key+".json")).write_text(json.dumps(data, indent=2)+"\n")
    print("tools/byte_progress.compare agrees on both full bodies and relocation fields")
    print("checked", len(edges), "instruction edges,", len(SLOTS), "R_X86_64_RELATIVE slots")
    print("unplaced object bodies", sha(bodies))


if __name__ == "__main__":
    main()
