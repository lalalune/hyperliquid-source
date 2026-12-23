"""Compare FDE-selected exception tables and dispatch for transient reserves."""
import io
import sys
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "reserve-cleanup-3918"))
from cleanup import ADDRESS, STORAGE, REHASH, compare, data, run, v

SITES = {
    ADDRESS: [(0, 629, 0, 0), (629, 10, 1062, 0), (639, 444, 0, 0)],
    STORAGE: [(0, 629, 0, 0), (629, 10, 1062, 0), (639, 444, 0, 0)],
    REHASH: [(0, 256, 0, 0), (256, 13, 780, 0), (783, 10, 801, 1), (793, 14, 0, 0)],
}


def parse(raw):
    stream = io.BytesIO(raw)

    def uleb():
        result = shift = 0
        while True:
            byte = stream.read(1)[0]
            result |= (byte & 127) << shift
            if byte < 128:
                return result
            shift += 7

    v.require(stream.read(1) == b"\xff", "unexpected LPStart")
    types = stream.read(1)[0]
    v.require(types in (0xff, 0x9b), "type encoding")
    if types == 0x9b:
        v.require(uleb() + stream.tell() == len(raw), "type table end")
    v.require(uleb() == 1, "call site encoding")
    end = uleb() + stream.tell()
    entries = []
    while stream.tell() < end:
        entries.append(tuple(uleb() for _ in range(4)))
    v.require(stream.tell() == end, "site overrun")
    tail = stream.read()
    v.require(tail == (bytes.fromhex("7f00000000") if types == 0x9b else b""), "action tail")
    return entries


def extract(elf, wanted):
    hdr = elf.get_section_by_name(".eh_frame_hdr")
    buf = hdr.data()
    v.require(buf[:4].hex() == "011b033b", "frame index encoding")
    section = elf.get_section_by_name(".eh_frame")
    base = section["sh_addr"]
    v.require(struct.unpack_from("<i", buf, 4)[0] + hdr["sh_addr"] + 4 == base, "frame base")
    frames = CallFrameInfo(io.BytesIO(section.data()), section.data_size, section["sh_addr"],
                           DWARFStructs(True, 32, 8), for_eh_frame=True)
    result = {}
    count, = struct.unpack_from("<I", buf, 8)
    for a, b in struct.iter_unpack("<ii", buf[12:12+8*count]):
        start = hdr["sh_addr"] + a
        if start not in wanted:
            continue
        key = wanted[start]
        fde = hdr["sh_addr"] + b
        f = frames._parse_entry_at(fde - base)
        size = f.header.address_range
        v.require(key not in result and f.header.initial_location == start and
                  size == (807 if key == REHASH else 1083), "bad FDE")
        raw = data(elf, ".gcc_except_table", f.lsda_pointer, 32 if key == REHASH else 21)
        sites = parse(raw)
        v.require(sites == SITES[key], "unexpected call sites")
        body = data(elf, ".text", start, size)
        ins = {i.address: i for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(body, 0)}
        routes = []
        for lo, length, pad, action in sites:
            if not pad:
                continue
            call, = [i for off, i in ins.items() if lo <= off < lo + length and i.mnemonic == "call"]
            v.require(call.address + call.size == lo + length, "return address")
            first = next(i for off, i in ins.items() if off >= pad and i.mnemonic == "call")
            v.require(pad in ins, "landing pad boundary")
            routes.append([call.address, pad, first.address, action])
        expected = [[265, 780, 788, 0], [788, 801, 801, 1]] if key == REHASH else [[634, 1062, 1070, 0]]
        v.require(routes == expected, "dispatch mismatch")
        result[key] = dict(start=hex(start), fde=hex(fde), lsda=hex(f.lsda_pointer),
                           raw=raw.hex(), sites=sites, routes=routes,
                           frame=data(elf, ".eh_frame", fde, f.header.length + 4).hex())
    v.require(set(result) == set(SITES), "missing frame")
    return result


def check(t, path):
    _, (elf, nodes, _) = compare(t, path)
    symbol = next(r["symbol"][6:] for r in nodes[ADDRESS][1]["relocations"] if r["offset"] == 158)
    fn, = elf.get_section_by_name(".symtab").get_symbol_by_name(symbol)
    addresses = {nodes[k][0]: k for k in (ADDRESS, STORAGE)}
    addresses[fn["st_value"]] = REHASH
    native = extract(ELFFile(io.BytesIO(t.raw)), {k: k for k in SITES})
    linked = extract(elf, addresses)
    rows = []
    for key, target in native.items():
        local = linked[key]
        v.require(target["raw"] == local["raw"], "exception table differs")
        raw = bytes.fromhex(target["raw"])
        a, b = [bytes.fromhex(x["frame"]) for x in (target, local)]
        v.require(len(a) == len(b) and a[16] == b[16] == 4, "augmentation size")
        differences = [i for i in range(len(a)) if a[i] != b[i]]
        v.require(set(differences) <= set(range(4, 12)) | set(range(17, 21)), "CFI differs")
        for record, frame in [(target, a), (local, b)]:
            for off, field in [(8, "start"), (17, "lsda")]:
                value = struct.unpack_from("<i", frame, off)[0]
                v.require(int(record["fde"], 16) + off + value == int(record[field], 16), "frame pointer")
        changed = bytearray(raw)
        idx = raw.index(bytes.fromhex("8c06" if key == REHASH else "a608"))
        changed[idx] += 1
        wrong = parse(changed)
        v.require(wrong != SITES[key] and wrong[1][2] == SITES[key][1][2] + 1, "redirect")
        rows.append(dict(target=target, linked=local, fde_differences=differences,
                         rejected_lsda=changed.hex(), rejected_pad=wrong[1][2]))
    # Identical site tables cannot distinguish the two prologues and epilogues.
    for key, other in [(ADDRESS, STORAGE), (STORAGE, ADDRESS)]:
        v.require(native[key]["raw"] == linked[other]["raw"], "expected site alias")
        a = bytes.fromhex(native[key]["frame"])
        b = bytes.fromhex(linked[other]["frame"])
        misses = [i for i in range(21, len(a)) if a[i] != b[i]]
        v.require(misses, "wrong guard frame survived")
        rows.append(dict(start=hex(key), rejected_frame_from=hex(other), cfi_differences=misses))
    return rows


if __name__ == "__main__":
    run(check)
