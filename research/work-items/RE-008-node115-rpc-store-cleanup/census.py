"""RE-008 #3926. Check RPC store cleanup and its four collection callees."""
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
WINDOW_PREFIX = "node115-re008-rpc-store-cleanup-"
TX, BLOCK = 0x4f30d40, 0x4f31640
TX_TREE, TX_RING = 0x524e8d0, 0x5859db0
BLOCK_TREE, BLOCK_RING = 0x52514e0, 0x585c920
TAIL, TOKEN, FREE, ARC = 0x4f2cf20, 0x64e1088, 0x64df4a0, 0x64e4cb8
RESUME, PANIC = 0x63f0a50, 0x64df4c0
SLOTS = {FREE: 0x635de30, TOKEN: 0x15516f0, ARC: 0x5a8e7c0, PANIC: 0x1680cab}
SITES = {
    TX: {0x1d: FREE, 0x2e: TX_TREE, 0x3c: TX_RING, 0x58: FREE, 0x62: TOKEN, 0x76: TAIL,
         0x95: FREE, 0xa4: TOKEN, 0xb8: TAIL, 0xc0: RESUME, 0xc6: PANIC},
    BLOCK: {0x21: FREE, 0x73: BLOCK_RING, 0x8e: FREE, 0xad: BLOCK_TREE, 0xb7: TOKEN, 0xcf: TAIL,
            0xf2: FREE, 0xfc: TOKEN, 0x110: TAIL, 0x118: RESUME, 0x11e: PANIC},
    TX_TREE: {0x62: 0x51e06d0, 0x72: ARC, 0x87: 0x51e06d0, 0xca: 0x51bd0e0,
              0xd2: RESUME, 0xd8: PANIC},
    TX_RING: {0x68: ARC, 0xf5: ARC, 0x12c: PANIC, 0x140: 0x57dd490, 0x148: RESUME,
              0x178: ARC, 0x180: PANIC, 0x186: PANIC},
    BLOCK_TREE: {0x15: 0x51e6650, 0x28: FREE, 0x66: 0x51c4200, 0x71: 0x51e6650,
                 0x91: 0x51bf770, 0x99: RESUME, 0x9f: PANIC},
    BLOCK_RING: {0x5a: FREE, 0x73: 0x57e26f0, 0xae: 0x57e26f0, 0x100: 0x57d9340,
                 0x10b: PANIC, 0x130: 0x57d9340, 0x140: 0x57d9b70, 0x148: RESUME,
                 0x14e: PANIC, 0x154: PANIC},
}
ROLES = {FREE: "_rjem_sdallocx", TOKEN: "release", ARC: "9drop_slow", TAIL: "store..Tail",
         PANIC: "panic_in_cleanup", RESUME: "_Unwind_Resume", TX_TREE: "BTreeMap",
         BLOCK_TREE: "IntoIter", TX_RING: "VecDeque", BLOCK_RING: "VecDeque",
         0x51e06d0: "dying_next", 0x51e6650: "dying_next", 0x51bd0e0: "DropGuard",
         0x51bf770: "DropGuard", 0x57dd490: "Dropper", 0x51c4200: "store..Parent",
         0x57e26f0: "store..Parent", 0x57d9340: "store..Header", 0x57d9b70: "store..Header"}
LENGTH = {TX: 202, BLOCK: 290, TX_TREE: 220, TX_RING: 394, BLOCK_TREE: 163, BLOCK_RING: 344}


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


def extract(folder):
    funcs = {}
    for path in sorted(folder.glob("*.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            name = sym.name
            collection = "Drop$GT$4drop" in name and any(
                tag in name for tag in ("VecDeque", "IntoIter", "BTreeMap"))
            if sym["st_size"] == 1 or not ("store..Shared" in name or "store..Tail" in name or collection):
                continue
            sec = obj.get_section(sym["st_shndx"])
            check(sec.name == ".text."+name and not sym["st_value"]
                  and sec["sh_size"] == sym["st_size"] and name not in funcs, name)
            funcs[name] = obj, sec
    names = {}
    for a, label in [(TX, "alloc..sync..Arc"), (BLOCK, "store..Header")]:
        names[a], = [n for n in funcs if "store..Shared$LT$"+label in n]
    results = {}
    for a in ((TX, BLOCK) if folder.name == "o2" else LENGTH):
        name = names[a]
        obj, sec = funcs[name]
        body = sec.data()
        rows = []
        for r, _, n in relocs(obj, sec):
            off = r["r_offset"]
            dest = SITES[a][off]
            kind = 9 if dest in SLOTS else 4
            local = n.removeprefix(".text.")
            check(ROLES[dest] in local and names.setdefault(dest, local) == local, n)
            if dest in LENGTH:
                check(local in funcs and "Drop$GT$4drop" in local, local)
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
    return results, funcs[names[TAIL]][1].data()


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
    slots = {a: (t, v) for a, t, v in struct.iter_unpack("<QQq", dyn.data())
             if a in SLOTS or a == 0x649fa88}
    for addr, end in SLOTS.items():
        check(slots[addr] == (8, end) and end in index, "RELATIVE slot")
        print(hex(addr), "RELATIVE", hex(end))
    check(slots[0x649fa88] == (8, 0x432e8e) and read(0x432e8e, 25) == b"node/src/consensus/rpc.rs"
          and read(0x649fa90, 16) == struct.pack("<QII", 25, 108, 60), "RPC Location")
    check(index[0x4faf560]["end"] == 0x4faf9c0 and index[0x4faf9c0]["end"] == 0x4faffc1,
          "constructor and worker")
    for pc, opcode, end in [(0x4faf71d, "488d35", 0x91998a), (0x4faf82c, "488d3d", 0x919994),
                            (0x4faf991, "e8", TX), (0x4faf968, "e8", BLOCK),
                            (0x4fafa2d, "488d3d", 0x649fa88)]:
        op = bytes.fromhex(opcode)
        raw = read(pc, len(op)+4)
        check(raw.startswith(op) and destination(raw, pc, len(op)) == end, hex(pc))
        print(hex(pc), raw.hex(), "->", hex(end))
    check(read(0x91998a, 29) == b"rpc updateconsensus rpc store", "worker labels")
    # The constructor uses ULEB128 call-site fields and function-relative landing pads.
    ctor = 0x4faf560
    header = read(index[ctor]["lsda"], 5)
    check(header[:4] == bytes.fromhex("ff9b7501"), "constructor LSDA encoding")
    table = io.BytesIO(read(index[ctor]["lsda"]+5, header[4]))

    def uleb():
        value = 0
        for shift in range(0, 64, 7):
            byte, = table.read(1)
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("bad ULEB128")

    pads = []
    while table.tell() < header[4]:
        pads.append((ctor+uleb(), uleb(), ctor+uleb(), uleb()))
    for pc, cleanup, end in [(0x4faf613, 0x4faf991, TX), (0x4faf6eb, 0x4faf968, BLOCK)]:
        raw = read(pc-5, 20)
        check(raw[:5] == bytes.fromhex("bf38030000") and raw[14:16] == b"\x0f\x84", "allocation")
        failed = destination(raw, pc-5, 16)
        error = read(failed, 16)
        check(error[:10] == bytes.fromhex("bf08000000be38030000") and
              destination(error, failed, 12) == 0x64df490, "allocation error")
        site = failed+10
        begin, length, landing, action = next(row for row in pads if row[0] <= site < row[0]+row[1])
        check(site+6 <= begin+length and landing == cleanup-11 and not action and
              read(landing, 3) == bytes.fromhex("4889c3"), "constructor landing pad")
        print("call site", hex(begin), length, hex(landing), action, read(landing, 16).hex())
        check(read(cleanup-8, 8) == bytes.fromhex("488dbc24a0000000"), "stack input")
        print(hex(pc), raw.hex(), hex(failed), error.hex(), "cleanup", hex(cleanup), hex(end))
    builds, tail = extract(folder/"first/o3")
    check((builds, tail) == extract(folder/"second/o3"), "rebuild")
    controls = extract(folder/"first/o2")
    check(controls == extract(folder/"second/o2"), "control rebuild")
    for a, count in [(TX, 24), (BLOCK, 26)]:
        control = controls[0][a]
        stats = byte_progress.compare(control[1], read(a, LENGTH[a]), control[2])
        check(len(stats["non_relocation_difference_offsets"]) == count, "O2")
        print("O2", hex(a), sha(control[1]), stats["non_relocation_difference_offsets"])
    check(len(tail) == 6 and index[TAIL]["end"] == TAIL+533, "tail")
    print("unmatched tail", hex(TAIL), len(tail), sha(tail), 533, sha(read(TAIL, 533)))
    for addr in ROLES:
        check(addr in index or addr in SLOTS or addr == RESUME, hex(addr))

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
        records.append(dict(start=a, end=a+size, fde=fde, units=8,
                            symbol=name, source_offset=len(bodies), source_body_sha256=sha(body),
                            target_body_sha256=sha(target), relocations=rows, comparison=stats))
        bodies.extend(body)
    doc = dict(target="node115", sha256=SHA, records=records)
    for filename, raw in [("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", bodies)]:
        if write:
            (HERE/filename).write_bytes(raw)
        check((HERE/filename).read_bytes() == raw, filename)
    print("PASS RPC store drops and four existing collection helpers, checked 1613 low-bit mutations")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base+"/bodies.bin", base+"/census.json"
    windows = []
    for i, (va, what) in enumerate([(TX, "RPC transaction store cleanup"), (BLOCK, "RPC block store cleanup")]):
        rec = records[i]
        check(rec["start"] == va and rec["end"] == va+LENGTH[va], "candidate")
        windows.append(dict(
            id=WINDOW_PREFIX+format(va, "x"), component="consensus", target="node115",
            label=f"{what} ({hex(va)})",
            start=va, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
            source=dict(path=path, encoding="binary", offset=rec["source_offset"],
                        length=LENGTH[va], body_sha256=rec["source_body_sha256"]),
            source_kind="Rust 1.95.0 RPC store drop reconstruction",
            boundary_basis="Complete node #115 .text FDE and STT_FUNC, RPC constructor cleanup xrefs",
            evidence=report, relocations=dict(path=report, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, report: census_sha})


if __name__ == "__main__":
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
