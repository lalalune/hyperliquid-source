"""RE-001 #3906. Standalone comparison of the nested parallel collector in node #115."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
spec = importlib.util.spec_from_file_location("nested", ITEMS/"RE-001-node115-l1map-nested-rows/census.py")
nested = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nested)
prior = nested.prior
ROOT, SMALL, SORT, PANIC, RESUME = 0x3c6e0e0, 0x436ef10, 0x64e9028, 0x64df4c0, 0x63f0a50
WINDOW_PREFIX = "node115-foundation-parallel-nested-"
GOT = {SORT: 0x36e50d0, PANIC: 0x1680cab, 0x64efa28: 0x5cad7b0}
ROLES = [
    ("ParallelExtend", 0x3d9d790), ("dedup_by", 0x3d9ba40), ("9from_iter", 0x387cc00),
    ("9shrink_to", 0x45637d0), ("insertion_sort_shift_left", SMALL), ("driftsort_main", SORT),
    ("8VecDeque", 0x3cfab20), ("panic_in_cleanup", PANIC), ("3vec3Vec", 0x3cf4a70),
    ("panic_in_cleanup", PANIC), ("3vec3Vec", 0x452e090), ("_Unwind_Resume", RESUME),
    ("panic_in_cleanup", PANIC),
]
nested.MATCHES = {ROOT: (379, 60, []), SMALL: (314, 0, [])}


def units(directory):
    files = []
    roots = []
    for path in sorted(directory.glob("driver.state*.rcgu.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        if not (obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64"):
            raise AssertionError()
        files.append(obj)
        for s in obj.get_section_by_name(".symtab").iter_symbols():
            if (s["st_size"] and s.name.startswith("_RINvXC") and "5state" in s.name
                    and "13from_par_iter" in s.name):
                if not ("L1Map" in s.name and "FilterMap" in s.name):
                    raise AssertionError()
                roots.append((obj, s))
    root, = roots
    return files, root


def function(obj, sym):
    sec = obj.get_section(sym["st_shndx"])
    if not (sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0):
        raise AssertionError()
    if not (sym["st_size"] == sec.data_size and sec.name == ".text."+sym.name):
        raise AssertionError()
    return sec


def resolve(files, obj, ref, name):
    name = name.removeprefix(".text.")
    if ref["st_shndx"] == "SHN_UNDEF":
        matches = [(f, s) for f in files for s in f.get_section_by_name(".symtab").iter_symbols()
                   if s.name == name and s["st_size"] and s["st_info"]["bind"] != "STB_LOCAL"]
    else:
        matches = [(obj, s) for s in obj.get_section_by_name(".symtab").iter_symbols()
                   if s.name == name and s["st_shndx"] == ref["st_shndx"] and s["st_size"]]
    hit, = matches
    return hit


def compare(obj, sym, addr, roles, frames, read):
    sec = function(obj, sym)
    code = sec.data()
    frame = frames[addr]
    size = frame["end"]-addr
    expected = [(9 if dest in GOT or dest == 0x64dfb50 else 4, role, dest) for role, dest in roles]
    fields, names = prior.extract(obj, sec, expected, read)
    dests = [d for _, d in roles]
    target = read(addr, size)

    def accepts(raw):
        return prior.equal(addr, raw, code, fields, dests)

    if not (accepts(target) and not accepts(target[:-1]) and not accepts(target+b"\0")):
        raise AssertionError()
    if not (not accepts(read(addr+1, size))):
        raise AssertionError()
    for i in range(size):
        bad = bytearray(target)
        bad[i] ^= 1
        if not (not accepts(bad)):
            raise AssertionError()
    if addr == ROOT:
        bad = bytearray(target)
        off = fields[5]["offset"]
        struct.pack_into("<i", bad, off, GOT[SORT]-addr-off-4)
        if not (not accepts(bad)):
            raise AssertionError()
    raw = sum(x == y for x, y in zip(code, target))
    print(hex(addr), hex(frame["end"]), "raw", raw, "/", size, "outside", size-4*len(fields))
    return dict(start=addr, end=frame["end"], frame=frame, raw_target=target.hex(), raw_equal=raw,
                target_body_sha256=prior.sha(target), source_body_sha256=prior.sha(code),
                symbol=sym.name, relocations=fields, symbols=names, destinations=dests,
                unwind=nested.unwind(obj, sym, frame, read))


def inspect(directory, frames, read):
    files, (obj, sym) = units(directory/"split")
    row = compare(obj, sym, ROOT, ROLES, frames, read)
    sec = function(obj, sym)
    calls = obj.get_section_by_name(".rela"+sec.name).iter_relocations()
    helpers = []
    for rel, name, dest in zip(calls, row["symbols"], row["destinations"], strict=True):
        if dest in (PANIC, RESUME):
            continue
        ref = obj.get_section_by_name(".symtab").get_symbol(rel["r_info_sym"])
        unit, fn = resolve(files, obj, ref, name)
        code = function(unit, fn).data()
        addr = GOT.get(dest, dest)
        if addr == SMALL:
            helper = compare(unit, fn, addr, [("memcmp", 0x64dfb50)], frames, read)
        else:
            size = frames[addr]["end"]-addr
            if not (len(code) != size):
                raise AssertionError()
            print(hex(addr), "miss", len(code), "vs", size)
            helper = dict(start=addr, end=frames[addr]["end"], symbol=fn.name, status="extent mismatch",
                          source_length=len(code), source_body_sha256=prior.sha(code),
                          target_body_sha256=prior.sha(read(addr, size)))
        helpers.append(helper)
    _, control = units(directory/"flat")
    flat = function(*control).data()
    if not (len(flat) == 373 and len(sec.data()) == 379):
        raise AssertionError()
    print("flat control", len(flat), prior.sha(flat))
    row.update(source_offset=0, helpers=helpers, flat=flat.hex(), caller=read(0x3bf7a96, 36).hex())
    return sec.data(), row


def build_delta(records, bodies_sha, census_sha):
    row, = records
    packet = ITEMS / HERE.name
    src, doc = str(packet/"bodies.bin"), str(packet/"census.json")
    w = dict(id=WINDOW_PREFIX+"3c6e0e0", target="node115", component="foundation",
             label="L1Map::from_par_iter, 20-byte key and nested map (representative layout)",
             start=ROOT, end=row["end"], target_body_sha256=row["target_body_sha256"],
             source=dict(path=src, encoding="binary", offset=0, length=379, body_sha256=row["source_body_sha256"]),
             source_kind="Rust 1.95.0 L1Map parallel collection with Rayon",
             boundary_basis="Complete FDE and STT_FUNC with caller, PC-relative fields, CFI and LSDA",
             evidence=doc, relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={src: bodies_sha, doc: census_sha})


def main():
    if not __debug__:
        raise SystemExit("Assertions required")
    sys.path.insert(0, "tools")
    from fde_extents import eh_frame_records
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not (len({p.resolve() for p in args.builds}) == 2):
        raise AssertionError()
    image = Path("artifacts/node/115/hl-node").read_bytes()
    if not (prior.sha(image) == nested.SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(image))
    frames = {r["start"]: r for r in eh_frame_records(image)[1]}
    text = elf.get_section_by_name(".text")

    def read(addr, size):
        offset, = elf.address_offsets(addr, size)
        return image[offset:offset+size]

    for addr in (ROOT, SMALL, 0x3bf6950):
        if not (text["sh_addr"] <= addr < frames[addr]["end"] <= text["sh_addr"]+text.data_size):
            raise AssertionError()
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    start, pc = 0x3bf6950, 0x3bf7ab5
    if not (pc+5 < frames[start]["end"]):
        raise AssertionError()
    ins = list(decoder.disasm(read(start, pc+5-start), start))[-1]
    if not (ins.address == pc and ins.bytes == b"\xe8"+struct.pack("<i", ROOT-pc-5)):
        raise AssertionError()
    print("caller", hex(start), hex(pc), ins.bytes.hex())
    dyn = {r["r_offset"]: r for name in (".rela.dyn", ".rela.plt")
           for r in elf.get_section_by_name(name).iter_relocations()}
    for slot, addr in GOT.items():
        r = dyn[slot]
        if not ((r["r_info_type"], r["r_info_sym"], r["r_addend"]) == (8, 0, addr)):
            raise AssertionError()
        print("RELATIVE", hex(slot), hex(addr))
    for slot, name in [(0x64dfb50, "memcmp"), (0x64ee178, "_Unwind_Resume")]:
        r = dyn[slot]
        if not (r["r_info_type"] == (7 if slot == 0x64ee178 else 6) and r["r_addend"] == 0):
            raise AssertionError()
        if not (elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == name):
            raise AssertionError()
    if not (read(RESUME, 6) == b"\xff\x25"+struct.pack("<i", 0x64ee178-RESUME-6)):
        raise AssertionError()
    body, row = inspect(args.builds[0], frames, read)
    if not (inspect(args.builds[1], frames, read) == (body, row)):
        raise AssertionError()
    doc = dict(target_sha256=nested.SHA, records=[row])
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        if not ((HERE/name).read_bytes() == data):
            raise AssertionError()
        print(name, prior.sha(data))
    print(nested.SHA, "two builds, lengths, flips, shifts and sort slot redirect passed")


if __name__ == "__main__":
    main()
