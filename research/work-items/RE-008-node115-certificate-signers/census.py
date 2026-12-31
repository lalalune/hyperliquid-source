"""RE-008 #3926. Check certificate signer collection and the in-build iterator and search helpers."""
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
WINDOW_PREFIX = "node115-re008-certificate-signers-"
QC, TC = 0x4e00160, 0x4dffc40
QSTEP, TSTEP, RING = 0x513b200, 0x51354a0, 0x57f54e0
VERIFY = 0x595f880
QSET, TSET = 0x53492e0, 0x53499d0
COMPARE, FAIL = 0x64dfb50, 0x64df830
ASCEND, DESCEND = 0x64a3718, 0x64a2068
PATH = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs"
LOC = {ASCEND: (PATH, 534, 47), DESCEND: (PATH, 161, 36)}
# Existing batch 13 caller, checked as the incoming QC edge only.
CALLER_SLOTS = {0x64e64b0: 0x595e5c0, 0x64e8780: 0x595bc40, 0x64e64b8: 0x57e8bd0, 0x64df4c0: 0x1680cab}
CALLER_ROLES = {0x64e64b0: "stakes_for", 0x64e8780: "has_quorum", 0x64e64b8: "verify_signature",
                0x64df4c0: "panic_in_cleanup", 0x51dc470: "10dying_next", 0x5242510: "Drop$GT$4drop",
                0x63f0a50: "_Unwind_Resume"}
SITES = {
    VERIFY: {0x29: 0x64e64b0, 0x48: QC, 0x85: 0x64e8780, 0x2e9: QSTEP, 0x376: 0x64e64b8,
             0x417: 0x51dc470, 0x457: 0x51dc470, 0x485: 0x5242510, 0x48d: 0x63f0a50, 0x493: 0x64df4c0},
    QC: {0x135: COMPARE, 0x1a6: QSTEP, 0x2cb: RING, 0x374: QSTEP,
         0x39d: RING, 0x3ef: QSTEP, 0x514: QSET},
    TC: {0x129: COMPARE, 0x196: TSTEP, 0x2bb: RING, 0x364: TSTEP,
         0x38d: RING, 0x3df: TSTEP, 0x4f8: TSET},
    QSTEP: {0x1ff: ASCEND, 0x205: FAIL, 0x20e: DESCEND, 0x214: FAIL},
    TSTEP: {0x20d: ASCEND, 0x213: FAIL, 0x21c: DESCEND, 0x222: FAIL},
    RING: dict.fromkeys([0x44, 0xb4, 0x108, 0x171, 0x19c], COMPARE),
}
LENGTH = {QC: 1328, TC: 1300, QSTEP: 538, TSTEP: 552, RING: 459, VERIFY: 1175}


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
    for file in sorted(folder.glob("consensus_types.consensus_types.*.o")):
        obj = ELFFile(io.BytesIO(file.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if not sym["st_size"]:
                continue
            name = sym.name
            sec = obj.get_section(sym["st_shndx"])
            symbols[name] = obj, sec, sym["st_value"]
            if sym["st_info"]["type"] != "STT_FUNC":
                continue
            if not any(k in name for k in ("2Qc17verify_signatures", "collect_signers", "btree..map..Iter$", "16binary_search_by17h", "btree..set..BTreeSet$")):
                continue
            check(sec.name == ".text."+name and not sym["st_value"] and
                  sec["sh_size"] == sym["st_size"] and name not in funcs, name)
            funcs[name] = obj, sec
    return funcs, symbols


def location(symbols, name, address):
    obj, sec, off = symbols[name]
    path, line, col = LOC[address]
    check(sec.data()[off:off+24] == bytes(8)+struct.pack("<QII", len(path), line, col), name)
    (r, sym, _), = [x for x in relocs(obj, sec) if x[0]["r_offset"] == off]
    check(r["r_info_type"] == 1, "absolute path pointer")
    raw = obj.get_section(sym["st_shndx"]).data()
    start = sym["st_value"]+r["r_addend"]
    check(raw[start:start+len(path)] == path, "object path")


def extract(folder, a):
    funcs, symbols = functions(folder)
    step, collect = (QSTEP, QSET) if a == QC else (TSTEP, TSET)
    obj, sec = funcs["collect_signers"]
    names = {a: "collect_signers"}
    for r, _, n in relocs(obj, sec):
        dest = SITES[a][r["r_offset"]]
        if dest == COMPARE:
            continue
        name = n.removeprefix(".text.")
        check(name in funcs and names.setdefault(dest, name) == name, n)
    check("4next17h" in names[step] and "btree..map..Iter" in names[step] and
          "16binary_search_by17h" in names[RING] and "VecDeque" in names[RING] and
          "BTreeSet" in names[collect] and "9from_iter17h" in names[collect], names)
    results = {}
    selected = [a, step, RING]
    if a == QC:
        names[VERIFY], = [n for n in funcs if "2Qc17verify_signatures" in n]
        selected.append(VERIFY)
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
            elif dest in CALLER_ROLES:
                kind = 9 if dest in CALLER_SLOTS else 4
                check(CALLER_ROLES[dest] in n, n)
            elif dest in names:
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
    return results, funcs[names[collect]][1].data()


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
    slots = {a: (t, v) for a, t, v in struct.iter_unpack("<QQq", dyn.data()) if a in (*LOC, COMPARE, FAIL, *CALLER_SLOTS)}
    for addr, end in CALLER_SLOTS.items():
        check(slots[addr] == (8, end), "caller slot")
        print(hex(addr), "RELATIVE", hex(end))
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
    builds = {}
    for mode, a, caller, stop, call, collector in [
        ("qc", QC, 0x595f880, 0x595fd17, 0x595f8c7, QSET),
        ("tc", TC, 0x5960390, 0x59608a8, 0x59603d4, TSET),
    ]:
        code = read(call, 5)
        check(index[caller]["end"] == stop and caller <= call < stop-4 and
              code[0] == 0xe8 and destination(code, call, 1) == a, "caller")
        check(read(call+5, 6) == bytes.fromhex("0fb604243c2e"), "result tag")
        print(mode, hex(caller), hex(stop), hex(call), read(call-14 if a == QC else call-13, 25 if a == QC else 24).hex(), "->", hex(a))
        models, other = extract(folder/"first"/mode, a)
        check((models, other) == extract(folder/"second"/mode, a), "rebuild")
        check(len(other) == 293 and index[collector]["end"] == collector+415, "set control")
        print("unmatched set", hex(collector), 293, sha(other), 415, sha(read(collector, 415)))
        if RING in builds:
            check(builds[RING] == models[RING], "same search function")
        builds.update(models)
    control = []
    for pass_name in ("first", "second"):
        control.append(functions(folder/pass_name/"clone")[0]["collect_signers"][1].data())
    check(control[0] == control[1] and len(control[0]) == 1330, "cloned keys")
    print("cloned keys control", len(control[0]), sha(control[0]))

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
        records.append(dict(start=a, end=a+size, fde=fde, units=4,
                            symbol=name, source_offset=len(bodies), source_body_sha256=sha(body),
                            target_body_sha256=sha(target), relocations=rows, comparison=stats))
        bodies.extend(body)
    doc = dict(target="node115", sha256=SHA, records=records)
    for filename, raw in [("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", bodies)]:
        if write:
            (HERE/filename).write_bytes(raw)
        check((HERE/filename).read_bytes() == raw, filename)
    print("PASS two signer collectors, three shared helper extents, QC caller, checked 5352 low-bit mutations")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base+"/bodies.bin", base+"/census.json"
    windows = []
    for i, (va, what) in enumerate([(QC, "Quorum"), (TC, "Timeout")]):
        rec = records[i]
        check(rec["start"] == va and rec["end"] == va+LENGTH[va], "candidate")
        windows.append(dict(
            id=WINDOW_PREFIX+format(va, "x"), component="consensus", target="node115",
            label=f"{what} certificate signer validation and collection ({hex(va)})",
            start=va, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
            source=dict(path=path, encoding="binary", offset=rec["source_offset"],
                        length=LENGTH[va], body_sha256=rec["source_body_sha256"]),
            source_kind="Rust 1.95.0 certificate key search and signer set collection",
            boundary_basis="Complete node #115 .text FDE and STT_FUNC, certificate verification caller xrefs",
            evidence=report, relocations=dict(path=report, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, report: census_sha})


if __name__ == "__main__":
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
