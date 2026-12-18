"""RE-008 #3926. Check the two weight sums and their two existing alloc helpers."""
from hashlib import sha256
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-re008-validator-weight-folds-"
SIGNED, TOTAL, STEP, RING = 0x4e44c00, 0x4e406f0, 0x5138730, 0x57f54e0
COMPARE, FAIL = 0x64dfb50, 0x64df830
ASCEND, DESCEND = 0x64a3718, 0x64a2068
PATH = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs"
VALIDATORS = b"node/src/consensus/validator_stakes.rs"
LOC = {ASCEND: (PATH, 534, 47), DESCEND: (PATH, 161, 36),
       0x649cd70: (VALIDATORS, 30, 15), 0x649cd58: (VALIDATORS, 26, 15)}
SITES = {
    SIGNED: {0x49: STEP, 0x81: STEP, 0xa6: STEP, 0x123: COMPARE, 0x1a7: RING},
    TOTAL: {0x282: ASCEND, 0x288: FAIL, 0x291: DESCEND, 0x297: FAIL},
    STEP: {0x1fb: ASCEND, 0x201: FAIL, 0x20a: DESCEND, 0x210: FAIL},
    RING: dict.fromkeys([0x44, 0xb4, 0x108, 0x171, 0x19c], COMPARE),
}
LENGTH = {SIGNED: 515, TOTAL: 669, STEP: 534, RING: 459}


def check(test, msg):
    if not test:
        raise ValueError(msg)


def sha(data):
    return sha256(data).hexdigest()


def u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def relocs(obj, sec):
    table = obj.get_section_by_name(".rela"+sec.name)
    tab = obj.get_section(table["sh_link"])
    for r in table.iter_relocations():
        sym = tab.get_symbol(r["r_info_sym"])
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        yield r, sym, name


def functions(folder):
    funcs = {}
    symbols = {}
    for file in sorted(folder.glob("stake.stake.*.o")):
        obj = ELFFile(io.BytesIO(file.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if not sym["st_size"]:
                continue
            name = sym.name
            sec = obj.get_section(sym["st_shndx"])
            symbols[name] = obj, sec, sym["st_value"]
            if sym["st_info"]["type"] != "STT_FUNC":
                continue
            check(sec.name == ".text."+name and not sym["st_value"] and
                  sec["sh_size"] == sym["st_size"] and name not in funcs, name)
            funcs[name] = obj, sec
    obj, caller = funcs["quorum"]
    sums = [n.removeprefix(".text.") for r, _, n in relocs(obj, caller) if "sat_sum" in n]
    check(len(set(sums)) == len(sums) == 2, "two quorum calls")
    return funcs, symbols, dict(zip([SIGNED, TOTAL], sums)), caller.data()


def location(symbols, name, address):
    obj, sec, off = symbols[name]
    path, line, col = LOC[address]
    check(sec.data()[off:off+24] == bytes(8)+struct.pack("<QII", len(path), line, col), name)
    (r, sym, _), = [x for x in relocs(obj, sec) if x[0]["r_offset"] == off]
    check(r["r_info_type"] == 1, "absolute path pointer")
    raw = obj.get_section(sym["st_shndx"]).data()
    start = sym["st_value"]+r["r_addend"]
    check(raw[start:start+len(path)] == path, "object path")


def extract(folder, units):
    funcs, symbols, names, caller = functions(folder/str(units))
    if units == 2:
        obj, sec = funcs[names[SIGNED]]
        for r, _, n in relocs(obj, sec):
            dest = SITES[SIGNED][r["r_offset"]]
            if dest in (STEP, RING):
                names[dest] = n.removeprefix(".text.")
        check("4next17h" in names[STEP] and "btree..map..Iter" in names[STEP] and
              "lookup_ring" in names[RING], names)
    selected = [SIGNED, STEP, RING] if units == 2 else [TOTAL]
    results = {}
    for a in selected:
        obj, sec = funcs[names[a]]
        body = sec.data()
        rows = []
        for r, _, n in relocs(obj, sec):
            off = r["r_offset"]
            dest = SITES[a][off]
            if dest in LOC:
                kind = 2
                location(symbols, n, dest)
            elif dest in (STEP, RING):
                kind = 4
                check(n.removeprefix(".text.") == names[dest], n)
            else:
                kind = 9
                check(n == "memcmp" if dest == COMPARE else "unwrap_failed" in n, n)
            check(r["r_info_type"] == kind and r["r_addend"] == -4 and u32(body, off) == 0, n)
            rows.append(dict(offset=off, width=4, type=kind, addend=-4, symbol=n, endpoint=hex(dest)))
        check([r["offset"] for r in rows] == list(SITES[a]), "fields")
        section = obj.get_section_by_name(".eh_frame")
        pc, = [r["r_offset"] for r, _, n in relocs(obj, section)
               if n.removeprefix(".text.") == names[a] and r["r_info_type"] == 2 and not r["r_addend"]]
        frames = section.data()
        cie = pc-4-u32(frames, pc-4)
        lsda = obj.get_section_by_name(".gcc_except_table."+names[a])
        results[a] = (names[a], body, rows, frames[cie:cie+4+u32(frames, cie)],
                      frames[pc-8:pc-4+u32(frames, pc-8)], lsda.data() if lsda else b"")
    other = TOTAL if units == 2 else SIGNED
    return results, funcs[names[other]][1].data(), caller


def destination(body, a, off):
    return a+off+4+struct.unpack_from("<i", body, off)[0]


def run(folder, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "wrong target")
    print("RE-008 #3926 Linux x86-64 node #115", SHA)
    elf = ELFFile(io.BytesIO(data))

    def read(a, size):
        off, = elf.address_offsets(a, size)
        return data[off:off+size]

    index = {r["start"]: r for r in fde_extents.eh_frame_records(data)[1]}
    text = elf.get_section_by_name(".text")
    dyn = elf.get_section_by_name(".rela.dyn")
    slots = {a: (t, v) for a, t, v in struct.iter_unpack("<QQq", dyn.data()) if a in (*LOC, COMPARE, FAIL)}
    t, v = slots[COMPARE]
    check(t & 0xffffffff == 6 and not v and
          elf.get_section(dyn["sh_link"]).get_symbol(t >> 32).name == "memcmp", "GLOB_DAT")
    check(slots[FAIL] == (8, 0x1680c10) and 0x1680c10 in index, "unwrap slot")
    print(hex(COMPARE), "GLOB_DAT memcmp", hex(FAIL), "RELATIVE 0x1680c10")
    for addr, (path, line, col) in LOC.items():
        typ, ptr = slots[addr]
        check(typ == 8 and read(ptr, len(path)) == path and
              read(addr+8, 16) == struct.pack("<QII", len(path), line, col), "Location")
        print(hex(addr), hex(ptr), path.decode(), line, col)
    for caller, stop, sites in [(0x4d3e1a0, 0x4d3e30d, (0x4d3e217, 0x4d3e2df)),
                                (0x2e112f0, 0x2e11afb, (0x2e117c0, 0x2e1188e))]:
        check(index[caller]["end"] == stop, "caller extent")
        for call, dst, loc in zip(sites, (SIGNED, TOTAL), (0x649cd70, 0x649cd58)):
            start = call-(12 if caller == 0x4d3e1a0 else 10)
            code = read(start, call+5-start)
            check(caller <= start < call < stop-4 and code[:3] == bytes.fromhex("488d35") and
                  destination(code, start, 3) == loc and code[-5] == 0xe8 and
                  destination(code, start, len(code)-4) == dst, "caller")
            print(hex(caller), hex(stop), hex(start), code.hex(), hex(call), "->", hex(dst))
    builds = {}
    for units, a, alt_length, neg_length in [(2, SIGNED, 369, 515), (4, TOTAL, 1021, 637)]:
        first = extract(folder/"first", units)
        check(first == extract(folder/"second", units), "rebuild")
        models, other, caller = first
        funcs, _, names, _ = functions(folder/"control"/str(units))
        neg = funcs[names[a]][1].data()
        body, rows = models[a][1:3]
        check(len(other) == alt_length and len(caller) == 351 and len(neg) == neg_length, "variants")
        print("units", units, "other fold", len(other), sha(other), "caller", len(caller), sha(caller))
        print("single saturating_add", hex(a), len(neg), sha(neg))
        if len(neg) == len(body):
            masked = {i+j for i in SITES[a] for j in range(4)}
            diff = [i for i in range(len(body)) if i not in masked and neg[i] != body[i]]
            check(diff and not byte_progress.compare(neg, read(a, len(body)), rows)["relocation_qualified"],
                  "same-length control")
            print("unmasked differences", len(diff), "first", hex(diff[0]))
        builds.update(models)

    records, bodies = [], bytearray()
    for a, size in LENGTH.items():
        fde = index[a]
        name, body, rows, cie, frame, lsda = builds[a]
        check(text["sh_addr"] <= a < fde["end"] == a+size <= text["sh_addr"]+text["sh_size"]
              and len(body) == size, "extent")
        target = read(a, size)
        stats = byte_progress.compare(body, target, rows)
        check(stats["relocation_qualified"], stats)
        print(hex(a), hex(a+size), name, sha(body), sha(target), stats)
        placed = bytearray(body)
        for r in rows:
            off = r["offset"]
            end = int(r["endpoint"], 16)
            check(destination(target, a, off) == end, "target endpoint")
            struct.pack_into("<i", placed, off, end+r["addend"]-a-off)
            print(hex(a+off), r["type"], r["symbol"], hex(end))
        check(placed == target, "placement")
        tc = read(fde["cie"], len(cie))
        tf = read(fde["fde"], 4+u32(read(fde["fde"], 4), 0))
        k = 21 if lsda else 17
        check((tc == cie if not lsda else tc[:19]+tc[23:] == cie[:19]+cie[23:]) and
              frame[12:17] == tf[12:17] and frame[k:].rstrip(b"\0") == tf[k:].rstrip(b"\0") and
              bool(lsda) == bool(fde["lsda"]) and (not lsda or read(fde["lsda"], len(lsda)) == lsda), "CFI")
        print("placed", sha(placed), "FDE", hex(fde["fde"]), "CFI", frame[k:].hex(), "LSDA", lsda.hex() or "-")

        def agrees(candidate):
            return (len(candidate) == size and
                    byte_progress.compare(body, candidate, rows)["relocation_qualified"] and
                    all(destination(candidate, a, off) == end for off, end in SITES[a].items()))

        check(agrees(target) and not agrees(target[:-1]) and not agrees(target+b"\0"), "extent controls")
        for i in range(size):
            bad = bytearray(target)
            bad[i] ^= 1
            check(not agrees(bad), i)
        records.append(dict(start=a, end=a+size, fde=fde, units=4 if a == TOTAL else 2,
                            symbol=name, source_offset=len(bodies), source_body_sha256=sha(body),
                            target_body_sha256=sha(target), relocations=rows, comparison=stats))
        bodies.extend(body)
    doc = dict(target="node115", sha256=SHA, records=records)
    for filename, raw in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", bodies)]:
        if write:
            (HERE/filename).write_bytes(raw)
        check((HERE/filename).read_bytes() == raw, filename)
    print("PASS two sums, two existing helpers, checked 2177 low-bit mutations")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base+"/bodies.bin", base+"/census.json"
    windows = []
    for i, (va, what) in enumerate([(SIGNED, "selected"), (TOTAL, "total")]):
        rec = records[i]
        check(rec["start"] == va and rec["end"] == va+LENGTH[va], "candidate")
        windows.append(dict(
            id=WINDOW_PREFIX+format(va, "x"), component="consensus", target="node115",
            label=f"Validator stakes saturating {what} weight sum ({hex(va)})",
            start=va, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
            source=dict(path=path, encoding="binary", offset=rec["source_offset"],
                        length=LENGTH[va], body_sha256=rec["source_body_sha256"]),
            source_kind="Rust 1.95.0 validator stake iterator and saturating sum",
            boundary_basis="Complete node #115 .text FDE and STT_FUNC, validator_stakes.rs caller Locations",
            evidence=report, relocations=dict(path=report, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, report: census_sha})


if __name__ == "__main__":
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
