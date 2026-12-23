"""RE-008 #3926. Compare the complete RPC materializer and its prefix collector."""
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
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
import byte_progress
import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-re008-rpc-try-process-"
OUTER, INNER = 0x50f95f0, 0x5b9cab0
PATH, LOCATION, TRACE = 0x432e8e, 0x64ab058, 0x4f13fd0
FREE, ARC, PANIC, RESUME = 0x64df4a0, 0x64e4cb8, 0x64df4c0, 0x63f0a50
MALLOC, ERROR, RESERVE, DROP = 0x64df480, 0x64df498, 0x5963a10, 0x5b231b0
SLOTS = {FREE: 0x635de30, ARC: 0x5a8e7c0, PANIC: 0x1680cab,
         MALLOC: 0x6355830, ERROR: 0x141e264}
LENGTH = {OUTER: 304, INNER: 567}
SITES = {
    OUTER: {57: INNER, 108: ARC, 200: FREE, 250: FREE, 258: RESUME, 300: PANIC},
    INNER: {58: PATH, 110: LOCATION, 120: TRACE, 157: MALLOC, 259: PATH, 316: LOCATION,
            321: TRACE, 369: RESERVE, 487: ERROR, 507: ARC, 528: ARC, 536: PANIC,
            549: DROP, 557: RESUME, 563: PANIC},
}
ROLES = {INNER: "SpecFromIter", FREE: "_rjem_sdallocx", ARC: "9drop_slow",
         PANIC: "panic_in_cleanup", RESUME: "_Unwind_Resume", TRACE: "4find",
         MALLOC: "_rjem_malloc", ERROR: "handle_error", RESERVE: "do_reserve_and_handle",
         DROP: "drop_in_place", PATH: "anon.", LOCATION: "anon."}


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


def symbols(folder):
    result = {}
    for path in sorted(folder.glob("*.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] not in ("STT_FUNC", "STT_OBJECT") or not sym["st_size"]:
                continue
            name = sym.name
            sec = obj.get_section(sym["st_shndx"])
            if name == "batch" or name.startswith("_ZN4core4iter8adapters11try_process") or "9from_iter" in name:
                check(sec.name == ".text."+name and not sym["st_value"]
                      and sec["sh_size"] == sym["st_size"] and name not in result, name)
            result[name] = obj, sec
    return result


def functions(table):
    outer, = [n for n in table if n.startswith("_ZN4core4iter8adapters11try_process")]
    inner, = [n for n in table if "SpecFromIter" in n and "9from_iter" in n]
    return {OUTER: outer, INNER: inner}


def extract(folder, read):
    table = symbols(folder)
    names = functions(table)
    names[BATCH] = "batch"
    results = {}
    for a in LENGTH:
        name = names[a]
        obj, sec = table[name]
        body = sec.data()
        rows = []
        for r, symbol, n in relocs(obj, sec):
            off = r["r_offset"]
            dest = SITES[a][off]
            kind = 9 if dest in SLOTS or dest in IMPORTS else 2 if dest in DATA else 4
            local = n.removeprefix(".text.")
            if dest in DATA and a == BATCH:
                check_data(obj, symbol, dest, read)
            else:
                check(ROLES[dest] in local and names.setdefault(dest, local) == local, n)
            if (kind == 4 and dest != RESUME) or (a == INNER and dest in (PATH, LOCATION)):
                check(local in table, local)
            check(r["r_info_type"] == kind and r["r_addend"] == (20 if dest == INIT+24 else -4) and u32(body, off) == 0, n)
            rows.append(dict(offset=off, width=4, type=kind, addend=r["r_addend"], symbol=n, endpoint=hex(dest)))
        check([r["offset"] for r in rows] == list(SITES[a]), "fields")
        section = obj.get_section_by_name(".eh_frame")
        pc, = [r["r_offset"] for r, _, n in relocs(obj, section)
               if n.removeprefix(".text.") == names[a] and r["r_info_type"] == 2 and not r["r_addend"]]
        frames = section.data()
        cie = pc-4-u32(frames, pc-4)
        lsda = obj.get_section_by_name(".gcc_except_table."+names[a])
        results[a] = (names[a], body, rows, frames[cie:cie+4+u32(frames, cie)],
                      frames[pc-8:pc-4+u32(frames, pc-8)], lsda.data() if lsda else b"")
    check(table[names[PATH]][1].data() == b"node/src/consensus/rpc.rs", "object path")
    obj, loc = table[names[LOCATION]]
    check(loc.data() == struct.pack("<QQII", 0, 25, 139, 51), "object Location")
    (r, _, path), = relocs(obj, loc)
    check((r["r_info_type"], r["r_addend"], r["r_offset"]) == (1, 0, 0) and
          table[path][1].data() == b"node/src/consensus/rpc.rs\0",
          "object Location reference")
    return results


def controls(folder):
    table = symbols(folder)
    return {va: table[n][1].data() for va, n in functions(table).items()}


def destination(body, a, off):
    return a+off+4+struct.unpack_from("<i", body, off)[0]


BATCH, END = 0x4faef80, 0x4faf555
COPY, MOVE, GROW, ONCE = 0x64df508, 0x64df568, 0x64ebb98, 0x64df9f0
INIT, VTABLE, LOC = 0x64f01c0, 0x63fe250, 0x63fe278
LAZY = [INIT, INIT+24, VTABLE, LOC, ONCE]
BINDINGS = [
    PATH, 0x649f9a8, 0x4f21110, COPY, OUTER, COPY, 0x5861e30, GROW, MOVE, PATH, 0x649f9c0,
    0x4f11940, COPY, 0x5b50990, FREE, INIT+24, 0x4f306e0, INIT+24, *LAZY,
    0x5b50990, FREE, FREE, 0x4f34080, *LAZY, FREE, RESUME, FREE, 0x4f306e0, PANIC,
    0x4f306e0, 0x4f30e10, 0x4f35b70, RESUME, PANIC,
]


def decode(b):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ops = list(md.disasm(b, 0))
    check(sum(i.size for i in ops) == len(b), "incomplete decode")
    return ops


LENGTH[BATCH] = END-BATCH
SITES[BATCH] = dict(zip([
    82, 169, 199, 253, 428, 564, 572, 632, 658, 687, 775, 780, 821, 845, 875, 910, 931,
    947, 967, 992, 999, 1006, 1025, 1083, 1113, 1172, 1185, 1241, 1266, 1273, 1280,
    1299, 1345, 1353, 1388, 1406, 1414, 1437, 1457, 1475, 1483, 1489,
], BINDINGS, strict=True))
SLOTS.update({GROW: 0x59633b0, ONCE: 0x5c87d50})
IMPORTS = {COPY: "memcpy", MOVE: "memmove"}
DATA = {PATH, LOCATION, 0x649f9a8, 0x649f9c0, INIT, INIT+24, VTABLE, LOC}
POINTERS = {LOCATION: PATH, 0x649f9a8: PATH, 0x649f9c0: PATH, LOC: 0x44e31f,
            INIT: 0x1568de0, VTABLE+24: 0x1568980, VTABLE+32: 0x155fd80,
            0x64ebb90: BATCH}
ROLES.update({OUTER: "11try_process", GROW: "grow_one", ONCE: "Once4call", **IMPORTS,
              0x4f21110: "4read", 0x4f11940: "4read", 0x5861e30: "4cost",
              0x5b50990: "Drop$GT$4drop", 0x4f306e0: "model..Row", 0x4f34080: "model..Parent",
              0x4f30e10: "model..Row", 0x4f35b70: "model..Header"})


def check_data(obj, symbol, to, read):
    addr = INIT if to == INIT+24 else to
    sec = obj.get_section(symbol["st_shndx"])
    raw = sec.data()
    size = {INIT: 32, VTABLE: 40, PATH: 25}.get(addr, 24)
    check(raw == read(addr, size), "builder data "+hex(addr))
    if addr == PATH:
        return
    fields = list(relocs(obj, sec))
    check([r["r_offset"] for r, _, _ in fields] == ([24, 32] if addr == VTABLE else [0]),
          "data reference offsets")
    for r, sym, label in fields:
        check(r["r_info_type"] == 1, "data reference kind")
        if addr in (INIT, VTABLE):
            check(label.startswith(".text.") and not r["r_addend"], "function pointer")
        else:
            start, length = r["r_addend"], u32(raw, 8)
            strings = obj.get_section(sym["st_shndx"]).data()
            check(strings[start:start+length] == read(POINTERS[addr], length), "source path")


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
    slots = {a: (t, v) for a, t, v in struct.iter_unpack("<QQq", dyn.data())
             if a in SLOTS or a in POINTERS or a in IMPORTS}
    for addr, value in POINTERS.items():
        check(slots[addr] == (8, value), "data RELATIVE")
        print(hex(addr), "RELATIVE", hex(value))
    for addr, name in IMPORTS.items():
        info, add = slots[addr]
        symbol = elf.get_section(dyn["sh_link"]).get_symbol(info >> 32)
        check(info & 0xffffffff == 6 and add == 0 and symbol.name == name, "dynamic import")
        print(hex(addr), "GLOB_DAT", name)
    for addr in set(BINDINGS) - DATA - set(SLOTS) - set(IMPORTS) - {RESUME}:
        check(addr in index, "direct endpoint FDE")
    for pc in (0x5a77f19, 0x5a79853):
        code = read(pc, 6)
        check(code[:2] == bytes.fromhex("ff15") and destination(code, pc, 2) == 0x64ebb90, "incoming")
        print("caller", hex(pc), code.hex(), hex(BATCH))
    for addr, end in SLOTS.items():
        check(slots[addr] == (8, end) and end in index, "RELATIVE slot")
        print(hex(addr), "RELATIVE", hex(end))
    check(slots[LOCATION] == (8, PATH) and read(PATH, 25) == b"node/src/consensus/rpc.rs"
          and read(LOCATION, 24) == struct.pack("<QQII", 0, 25, 139, 51), "target Location")
    stub = read(RESUME, 6)
    plt = elf.get_section_by_name(".rela.plt")
    slot = destination(stub, RESUME, 2)
    jump, = [r for r in plt.iter_relocations() if r["r_offset"] == slot]
    sym = elf.get_section(plt["sh_link"]).get_symbol(jump["r_info_sym"])
    check(stub[:2] == b"\xff\x25" and jump["r_info_type"] == 7 and
          sym.name == "_Unwind_Resume", "unwind PLT")
    print(hex(RESUME), stub.hex(), hex(slot), sym.name)
    for dest in (TRACE, RESERVE, DROP):
        check(dest in index, "helper FDE")
    caller, pc = 0x4faef80, 0x4faf12b
    check(index[caller]["end"] == 0x4faf555 and read(pc, 1) == b"\xe8"
          and destination(read(pc, 5), pc, 1) == OUTER, "batch call")
    check(read(0x4faf130, 14) == bytes.fromhex("4c39bc24500200000f8480010000"), "batch failure edge")
    print("caller", hex(caller), hex(pc), read(pc, 5).hex(), hex(OUTER))
    builds = extract(folder/"first/base", read)
    check(builds == extract(folder/"second/base", read), "rebuild")
    for mode in ("short_key", "wrong_flag"):
        bad = controls(folder/"first"/mode)
        check(bad == controls(folder/"second"/mode), "control rebuild")
        check(bad[OUTER] == builds[OUTER][1], "control must retain outer")
        other = bad[INNER]
        if mode == "short_key":
            check(len(other) == 567 and [i for i, (u, v) in enumerate(zip(other, builds[INNER][1]))
                                         if u != v] == [40, 227], mode)
        else:
            check(len(other) == 570, mode)
        print(mode, "outer unchanged, collector", len(other), sha(other))
    for mode, expected in [("wrong_count", [674]), ("wrong_limit", [603, 604]), ("wrong_flag", []),
                           ("simple_add", None)]:
        candidate, repeat = [symbols(folder/d/mode)["batch"][1].data() for d in ("first", "second")]
        check(candidate == repeat, mode)
        if expected is None:
            check(len(candidate) == 1483, "simple saturating add")
        else:
            diff = [j for j, (u, v) in enumerate(zip(builds[BATCH][1], candidate, strict=True)) if u != v]
            check(diff == expected, mode)
        print(mode, "builder", len(candidate), sha(candidate), expected)
    records, bodies = [], bytearray()
    for a, size in LENGTH.items():
        fde = index[a]
        name, body, rows, cie, frame, lsda = builds[a]
        check(text["sh_addr"] <= a < fde["end"] == a+size <= text["sh_addr"]+text["sh_size"]
              and len(body) == size, "extent")
        target = read(a, size)
        if a == BATCH:
            ins = decode(target)
            starts = {i.address for i in ins}
            jumps = [i for i in ins if i.mnemonic.startswith("j")]
            check(len(ins) == 288 and len(jumps) == 33 and
                  all(i.operands[0].imm in starts for i in jumps), "local CFG")
        stats = byte_progress.compare(body, target, rows)
        check(stats["relocation_qualified"], stats)
        print(hex(a), hex(a+size), name, sha(body), sha(target), stats)
        placed = bytearray(body)
        for r in rows:
            off = r["offset"]
            end = int(r["endpoint"], 16)
            check(destination(target, a, off) == end, "target endpoint")
            base = INIT if end == INIT+24 else end
            struct.pack_into("<i", placed, off, base+r["addend"]-a-off)
            print(hex(a+off), r["type"], r["symbol"], hex(end))
        check(placed == target, "placement")
        tc = read(fde["cie"], len(cie))
        tf = read(fde["fde"], 4+u32(read(fde["fde"], 4), 0))
        check(lsda and fde["lsda"], "expected exception metadata")
        k = 21
        check(tc[:19]+tc[23:] == cie[:19]+cie[23:] and
              frame[12:17] == tf[12:17] and frame[k:].rstrip(b"\0") == tf[k:].rstrip(b"\0") and
              read(fde["lsda"], len(lsda)) == lsda, "CFI")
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
        records.append(dict(start=a, end=a+size, fde=fde, units=16,
                            symbol=name, source_offset=len(bodies), source_body_sha256=sha(body),
                            target_body_sha256=sha(target), relocations=rows, comparison=stats))
        bodies.extend(body)
    doc = dict(target="node115", sha256=SHA, records=records)
    for filename, raw in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", bodies)]:
        if write:
            (HERE/filename).write_bytes(raw)
        check((HERE/filename).read_bytes() == raw, filename)
    print("PASS 2364 single-byte mutations and six extent controls")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base+"/bodies.bin", base+"/census.json"
    rec, helper, batch = records
    check(rec["start"] == OUTER and rec["end"] == OUTER+304 and helper["start"] == INNER, "bounds")
    window = dict(
        id=WINDOW_PREFIX+"50f95f0", component="consensus", dependency="rust-core", target="node115",
        label="core::iter::adapters::try_process for RPC handle materialization (0x50f95f0)",
        start=OUTER, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
        source=dict(path=path, encoding="binary", offset=0, length=304, body_sha256=rec["source_body_sha256"]),
        source_kind="Rust 1.95.0 core iterator adapter instantiated for an RPC lookup iterator",
        boundary_basis="Complete node #115 .text FDE and STT_FUNC, called by 0x4faef80 at 0x4faf12b",
        evidence=report, relocations=dict(path=report, pointer=["records", 0, "relocations"]))
    check(batch["start"] == BATCH and batch["end"] == END and batch["comparison"]["relocation_qualified"], "builder")
    candidate = dict(
        id=WINDOW_PREFIX+"4faef80", component="consensus", target="node115",
        label="RPC batch builder with fallible transaction lookup (0x4faef80)",
        start=BATCH, end=END, target_body_sha256=batch["target_body_sha256"],
        source=dict(path=path, encoding="binary", offset=batch["source_offset"], length=END-BATCH,
                    body_sha256=batch["source_body_sha256"]),
        source_kind="Rust 1.95.0 RPC batch probe",
        boundary_basis="Complete node #115 .text FDE against STT_FUNC batch, two RPC call sites", evidence=report,
        relocations=dict(path=report, pointer=["records", 2, "relocations"]))
    return dict(windows=[window, candidate], evidence_sha256={path: bodies_sha, report: census_sha})


if __name__ == "__main__":
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
