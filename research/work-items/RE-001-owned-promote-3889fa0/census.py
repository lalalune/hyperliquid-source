"""RE-001 #3906. Test ordering through the #115 collector's own sort relocations."""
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
spec = importlib.util.spec_from_file_location(
    "owned", ITEMS / "RE-001-node115-l1map-owned-row-inserts/census.py")
prior = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prior)
c = prior.c
ROOT, SMALL, BULK, GAP = 0x3889fa0, 0x43738a0, 0x3555ce0, 0x3dcda40
LABEL = "BTreeMap::from_iter from VecDeque, owned byte key and 32-byte value (layout model)"
WINDOW_PREFIX = "node115-alloc-owned-promote-"
c.TARGETS = {ROOT: ("text", LABEL, 0, [(0x3cdfee0, 0x3ce0118)])}


def is_root(name, addr):
    return (addr == ROOT and name.startswith("_RINvX") and "btree3map" in name
            and "9from_iter" in name and "vec_deque" in name)


c.is_root = is_root


def objects(directory):
    result = {}
    for path in sorted(directory.glob("driver.state*.rcgu.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        if not (obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64"):
            raise AssertionError()
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if not isinstance(sym["st_shndx"], int) or not sym["st_size"]:
                continue
            sec = obj.get_section(sym["st_shndx"])
            if sym["st_info"]["type"] == "STT_FUNC":
                if not (sym["st_value"] == 0 and sec.data_size == sym["st_size"]):
                    raise AssertionError()
            result.setdefault(sym.name, []).append((obj, sym, sec))
    return result


def check_dynamic(elf, read):
    dyn = {r["r_offset"]: r for name in (".rela.dyn", ".rela.plt")
           for r in elf.get_section_by_name(name).iter_relocations()}
    for slot, addr in prior.SLOTS.items():
        r = dyn[slot]
        if not ((r["r_info_type"], r["r_info_sym"], r["r_addend"]) == (8, 0, addr)):
            raise AssertionError()
    for slot, name in [(0x64df9f8, "bcmp"), (0x64dfb50, "memcmp"), (0x64df508, "memcpy"),
                       (0x64df568, "memmove"), (0x64ee178, "_Unwind_Resume")]:
        r = dyn[slot]
        if not (r["r_info_type"] == (7 if slot == 0x64ee178 else 6) and r["r_addend"] == 0):
            raise AssertionError()
        if not (elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == name):
            raise AssertionError()
    stub = read(prior.RESUME, 6)
    if not (stub[:2] == b"\xff\x25" and prior.rel(stub, 2, prior.RESUME)+4 == 0x64ee178):
        raise AssertionError()


def control(directory, read, code, positive):
    units = objects(directory)
    (obj, sym, sec), = [item for name, group in units.items() if is_root(name, ROOT) for item in group]
    if not ("7Reverse" in sym.name and sec.data() == code):
        raise AssertionError()
    dests = c.MATCHES[ROOT][2]
    fields, names = c.prior.extract(obj, sec, [(9 if d in prior.SLOTS else 4, c.ROLES[d], d)
                                                for d in dests], read)
    if not (c.prior.equal(ROOT, read(ROOT, len(code)), code, fields, dests)):
        raise AssertionError()
    result = dict(symbol=sym.name, edges=names)
    for addr in (BULK, SMALL):
        name = names[dests.index(addr)].removeprefix(".text.")
        (child, fn, section), = units[name]
        raw = section.data()
        if not ("7Reverse" in fn.name and len(raw) == c.MATCHES[addr][0]):
            raise AssertionError()
        if addr == BULK:
            if not (prior.sha(raw) == positive[addr]["source_body_sha256"]):
                raise AssertionError()
            result["bulk_sha256"] = prior.sha(raw)
            continue
        refs, _ = c.prior.extract(child, section, [(9, "memcmp", 0x64dfb50)]*2, read)
        if not (refs == positive[addr]["relocations"]):
            raise AssertionError()
        masked = {i for field in refs for i in range(field["offset"], field["offset"]+4)}
        target = read(addr, len(raw))
        diff = [i for i, (a, b) in enumerate(zip(raw, target)) if i not in masked and a != b]
        if not (diff and not c.prior.equal(addr, target, raw, refs, [0x64dfb50]*2)):
            raise AssertionError()
        result.update(insertion_sort=raw.hex(), unmasked_differences=diff)
        print("descending root and bulk unchanged, insertion sort differences", diff)
    return result


def inspect(directory, elf, frames, read):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    text = elf.get_section_by_name(".text")
    builds = []
    for key in ("text", "bytes"):
        units = objects(directory / key)
        code, row = c.trace(units, frames, read, decoder, text, ROOT)
        rows = {h["start"]: h for h in [row, *row["helpers"]]}
        if not (len(rows) == 13 and {a for a, h in rows.items() if h["status"] == "unmatched"} == {GAP}):
            raise AssertionError()
        if not (("6String" in row["symbol"]) == (key == "text")):
            raise AssertionError()
        builds.append((code, row, rows))
    (code, row, rows), (alt, _, others) = builds
    if not (code == alt and rows.keys() == others.keys()):
        raise AssertionError()
    if not (all(r["source_body_sha256"] == others[a]["source_body_sha256"] for a, r in rows.items())):
        raise AssertionError()
    row["bytes_symbols"] = {hex(a): h["symbol"] for a, h in others.items()}
    row["descending"] = control(directory / "descending", read, code, rows)
    sample = read(0x3ce00c9, 0x3ce011d-0x3ce00c9)
    if not (sample.startswith(bytes.fromhex("e852a687004885c00f84bb00000048837d183f0f86b0000000"))):
        raise AssertionError()
    row.update(source_offset=0, caller_bytes=sample.hex(), raw_target=read(ROOT, len(code)).hex(),
               insertion_target=read(SMALL, 347).hex())
    for a, r in rows.items():
        n = r["source_length"]
        src, = {s.data() for _, _, s in units[others[a]["symbol"]]}
        if not (prior.sha(src) == r["source_body_sha256"]):
            raise AssertionError()
        if a == GAP:
            r.update(source=src.hex(), target=read(a, r["end"]-a).hex())
            continue
        if not (not c.prior.equal(a, read(a+1, n), src, r["relocations"], r["destinations"])):
            raise AssertionError()
    bad = bytearray.fromhex(row["raw_target"])
    off = row["relocations"][6]["offset"]
    struct.pack_into("<i", bad, off, prior.SLOTS[0x64e9338]-ROOT-off-4)
    if not (not c.prior.equal(ROOT, bad, code, row["relocations"], row["destinations"])):
        raise AssertionError()
    return code, row


def build_delta(records, bodies_sha, census_sha):
    row, = records
    if not (row["start"] == ROOT):
        raise AssertionError()
    packet = ITEMS / HERE.name
    src, doc = str(packet/"bodies.bin"), str(packet/"census.json")
    window = dict(id=WINDOW_PREFIX+"3889fa0", target="node115", component="foundation",
                  dependency="rust-alloc", label=LABEL, start=ROOT, end=row["end"],
                  target_body_sha256=row["target_body_sha256"],
                  source=dict(path=src, encoding="binary", offset=0, length=row["source_length"],
                              body_sha256=row["source_body_sha256"]),
                  source_kind="Rust 1.95.0 alloc BTreeMap from_iter, two owned key models",
                  boundary_basis="Complete FDE and STT_FUNC, caller, operands, CFI, LSDA and ordering control",
                  evidence=doc, relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={src: bodies_sha, doc: census_sha})


def main():
    if not __debug__:
        raise SystemExit("Assertions required")
    sys.path.insert(0, "tools")
    from fde_extents import eh_frame_records
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not (len({d.resolve() for d in args.builds}) == 2):
        raise AssertionError()
    image = Path("artifacts/node/115/hl-node").read_bytes()
    if not (prior.sha(image) == prior.SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(image))
    frames = {f["start"]: f for f in eh_frame_records(image)[1]}

    def read(addr, size):
        offset, = elf.address_offsets(addr, size)
        return image[offset:offset+size]

    check_dynamic(elf, read)
    code, row = inspect(args.builds[0], elf, frames, read)
    if not (inspect(args.builds[1], elf, frames, read) == (code, row)):
        raise AssertionError()
    doc = dict(target_sha256=prior.SHA, records=[row])
    for name, data in [("bodies.bin", code), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        if not ((HERE/name).read_bytes() == data):
            raise AssertionError()
        print(name, prior.sha(data))
    print(prior.SHA, "two builds, two key models, descending control, shifts and GOT redirect passed")


if __name__ == "__main__":
    main()
