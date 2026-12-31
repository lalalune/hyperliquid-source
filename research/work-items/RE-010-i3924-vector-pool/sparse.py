"""RE-010 #3924. Place the four address predicates directly from rustc ET_REL."""
import importlib.util
import io
import json
import struct
import sys
from collections import Counter
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
POOL = HERE
spec = importlib.util.spec_from_file_location("pool", POOL / "verify.py")
pool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pool)
linked, check, disp = pool.linked, pool.check, pool.disp


def relas(obj, section):
    rel = obj.get_section_by_name(".rela" + section)
    syms = obj.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        s = syms.get_symbol(r["r_info_sym"])
        name = s.name or obj.get_section(s["st_shndx"]).name
        yield r["r_offset"], r["r_info_type"], name, s["st_value"], r["r_addend"]


def relocate(section, base, inputs, symbols, slots):
    data = bytearray(section.data())
    log = []
    for off, kind, name, value, add in inputs:
        place = base + off
        check(0 <= off <= len(data)-4 and disp(data, off) == 0, "nonempty RELA field")
        check(kind in (2, 4, 9), "unknown type")
        if kind == 9:
            check(not value and add == -4, "GOT symbol")
            address = slots[name]
        else:
            address = symbols[name, value]
        struct.pack_into("<i", data, off, address + add - place)
        log.append([place, kind, name, value, add, address])
    return bytes(data), log


def frames(objects, code, start, cie_base, hdr_base):
    # Only use the .rela.eh_frame initial_location links to select records.
    records, cies = {}, set()
    for obj in objects:
        data = obj.get_section_by_name(".eh_frame").data()
        cies.add(data[:4+disp(data, 0)])
        for off, kind, name, value, add in relas(obj, ".eh_frame"):
            if name not in code:
                continue
            at = off - 8
            n = disp(data, at) + 4
            check((kind, value, add, disp(data, off)) == (2, 0, 0, 0), "initial_location")
            check(name not in records and at+4 == disp(data, at+4), "CIE ref")
            check(disp(data, at+12) == code[name][1], "range")
            records[name] = bytearray(data[at:at+n])
    cie, = cies
    hdr, fdes, positions = bytearray(), bytearray(), []
    for name, (pc, size) in code.items():
        va = start + len(fdes)
        record = records[name]
        struct.pack_into("<Ii", record, 4, va + 4 - cie_base, pc - va - 8)
        fdes.extend(record)
        hdr.extend(struct.pack("<ii", pc - hdr_base, va - hdr_base))
        positions.append([pc, size, va, len(record)])
    return cie, bytes(fdes), bytes(hdr), positions


def run(tmp, node, elf, relative, memcmp):
    hashes, chunks = pool.build(tmp)
    start = relative[linked.external_call(node, 0x2c2093a)]
    probe = linked.link(tmp, ["keys.o", "classes.o"], start, 0x600000, 0x700000, 0x6500000)
    ro = elf.get_section_by_name(".rodata")
    table, low, enum, vectors = linked.locate(probe, ro, relative)
    keys, classes = [pool.read(tmp / name) for name in ("keys.o", "classes.o")]
    code, symbols, sections = {}, {}, {}
    pc = start
    for obj, key in zip([classes, classes, keys, classes], linked.NAMES, strict=True):
        sym, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
                if key in s.name and s["st_info"]["type"] == "STT_FUNC"]
        sect = obj.get_section(sym["st_shndx"])
        a = sect["sh_addralign"]
        pc = (pc + a-1) & -a
        check(sym["st_value"] == 0 and sym["st_size"] == sect.data_size, "FUNC")
        code[sect.name] = pc, sect.data_size
        symbols[sect.name, 0] = pc
        sections[sect.name] = obj, sect, pc
        pc += sect.data_size
    check(list(code.values()) == linked.text_targets(probe), "LLD layout")
    for site in (0x28ce4cd, 0x538da56, 0x5398876):
        check(relative[linked.external_call(node, site)] == list(code.values())[1][0], "caller")
    enum_name = list(code)[2].removeprefix(".text.")
    slots = {enum_name: enum, "memcmp": memcmp}
    data = {}
    for i, chunk in enumerate(chunks):
        address = vectors[chunk.hex()]["selected"]
        symbols[f".LCPI0_{i}", 16*i] = address
        data[address] = chunk
    lows = [s for s in keys.iter_sections() if s.name.startswith(".rodata..Lanon.")]
    check(len(lows) == 22 and all(s.data_size == 20 for s in lows), "key sizes")
    for i, s in enumerate(lows):
        symbols[s.name, 0] = low+20*i
    data[low] = b"".join(s.data() for s in lows)
    for name in list(code)[2:]:
        tab = name.replace(".text.", ".rodata.")
        obj = sections[name][0]
        sec = obj.get_section_by_name(tab)
        sections[tab] = obj, sec, table
        symbols[tab, 0] = table
        table += sec.data_size

    # Replay the same algorithm at LLD's probe layout as a separate oracle.
    relative_probe, cmp_probe = linked.dynamic(probe)
    slot_probe, = [s for s, f in relative_probe.items() if f == list(code.values())[2][0]]
    compact_slots = {enum_name: slot_probe, "memcmp": cmp_probe}
    compact = dict(symbols)
    for i, s in enumerate(lows):
        compact[s.name, 0] = probe.get_section_by_name(".lows")["sh_addr"] + 20*i
    vec = probe.get_section_by_name(".vectors")
    for i, chunk in enumerate(chunks):
        offset, = [j for j in range(0, vec.data_size, 16) if vec.data()[j:j+16] == chunk]
        compact[f".LCPI0_{i}", 16*i] = vec["sh_addr"] + offset
    tables = probe.get_section_by_name(".tables")
    text = probe.get_section_by_name(".text")
    for name in list(code)[2:]:
        tab = name.replace(".text.", ".rodata.")
        compact[tab, 0] = tables["sh_addr"] + symbols[tab, 0] - (table - tables.data_size)
    fields, controls = [], {}
    for name, (obj, sec, address) in sections.items():
        inputs = list(relas(obj, name))
        data[address], rows = relocate(sec, address, inputs, symbols, slots)
        fields.extend(rows)
        container = text if name in code else tables
        base = compact[name, 0]
        off = base - container["sh_addr"]
        comparison, _ = relocate(sec, base, inputs, compact, compact_slots)
        check(comparison == container.data()[off:off+len(comparison)], "LLD cross-check")
        for label, slot in slots.items():
            moved = dict(slots)
            moved[label] += 8
            other, _ = relocate(sec, address, inputs, symbols, moved)
            changed = [p for p, k, n, *_ in rows if k == 9 and n == label]
            controls.setdefault(label, []).extend(changed)
            expected = bytearray(data[address])
            for p in changed:
                struct.pack_into("<i", expected, p-address, disp(expected, p-address)+8)
            check(other == expected, "GOT perturbation")
    check(Counter(r[1] for r in fields) == {2:68, 4:1, 9:14}, "field count")
    check(len(controls["memcmp"]) == 12 and len(controls[enum_name]) == 2, "slot uses")

    # Predict the entire frame run and header entries from the preceding record.
    h = elf.get_section_by_name(".eh_frame_hdr")
    hb, buf = h["sh_addr"], h.data()
    check(buf[:4] == bytes([1, 27, 3, 59]) and len(buf) == 12+8*disp(buf, 8), "hdr format")
    prev = 0x4200690
    index, = [i for i in range(12, len(buf), 8) if hb + disp(buf, i) == prev]
    prior = hb + disp(buf, index+4)
    record = node._record_bytes(prior)
    check(prior+8+disp(record, 8) == prev and
          (prev+disp(record, 12)+15) & -16 == start, "predecessor")
    base, cie = prior + len(record), prior+4-disp(record, 4)
    args = [keys, classes], code, base, cie, hb
    c, f, entries, positions = frames(*args)
    shifted = frames(*args[:2], base+4, cie, hb)
    for i, (_, _, addr, _) in enumerate(positions):
        off = addr - base
        check(disp(shifted[1], off+4) == disp(f, off+4)+4 and
              disp(shifted[1], off+8) == disp(f, off+8)-4 and
              disp(shifted[2], 8*i+4) == disp(entries, 8*i+4)+4, "shifted unwind")
    check(hb+disp(buf, index+44) == base+len(f), "successor FDE")
    check(hb+disp(buf, index+40) == (pc+15) & -16, "successor PC")
    data.update({cie:c, base:f, hb+index+8:entries})
    return dict(target=linked.SHA, hashes=hashes, controls=controls, slots=slots,
                positions=positions, fields=fields, previous=[prev, prior, len(record)],
                slices={hex(k):v.hex() for k,v in sorted(data.items())})


def compare(elf, result):
    count, end = 0, 0
    for key, string in result["slices"].items():
        addr, rebuilt = int(key, 16), bytes.fromhex(string)
        check(addr >= end, "overlap")
        end = addr+len(rebuilt)
        seg, = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"
                and s["p_vaddr"] <= addr and end <= s["p_vaddr"]+s["p_filesz"]]
        elf.stream.seek(seg["p_offset"]+addr-seg["p_vaddr"])
        target = elf.stream.read(len(rebuilt))
        check(rebuilt == target, f"raw mismatch at {addr:#x}")
        count += linked.reject_changes(target, rebuilt)
    check(count == 1890+696+24+196+32, "byte sum")
    return count


if __name__ == "__main__":
    node = pool.unwind.load_target()
    check(sha256(node.data).hexdigest() == linked.SHA, "digest")
    elf = ELFFile(io.BytesIO(node.data))
    args = node, elf, *linked.dynamic(elf)
    with TemporaryDirectory(dir="work") as a, TemporaryDirectory(dir="work") as b:
        result = run(Path(a), *args)
        count = compare(elf, result)
        again = run(Path(b), *args)
        check(result == again and compare(elf, again) == count, "rebuild")
    path = HERE / "sparse.json"
    report = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if sys.argv[1:] == ["--write"]:
        path.write_text(report)
    check(report == path.read_text(), "record drift")
    print("RE-010 #3924 node #115", linked.SHA)
    for pc, size, fde, length in result["positions"]:
        print(hex(pc), "raw", size, "FDE", hex(fde), "raw", length)
    print("two builds, 83 RELA fields, 14 shifted GOT uses,", count, "mutations rejected each")
