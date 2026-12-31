"""RE-008 #3926. Check the RPC worker destructor and both local cleanup callees."""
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
WINDOW_PREFIX = "node115-re008-rpc-worker-drop-"
WORKER, RX, STORES = 0x4f35760, 0x4f354e0, 0x4f33710
TX, BLOCK, OWNER = 0x64e7258, 0x64e7260, 0x64e7208
QUEUE, COUNTER, PANIC = 0x64e72e8, 0x64e4ca8, 0x64df4c0
RESUME, CLOSE = 0x63f0a50, 0x5aab0d0
VT, POLL = 0x649fa68, 0x4faf9c0
SLOTS = {TX: 0x5a8e800, BLOCK: 0x5a8e320, OWNER: 0x5a8c110, QUEUE: 0x5a8d490,
         COUNTER: 0x5a8c0f0, PANIC: 0x1680cab, VT: WORKER, VT+24: POLL}
SITES = {
    WORKER: {0x1f: RX, 0x33: TX, 0x47: BLOCK, 0x51: RX, 0x65: TX, 0x79: BLOCK,
             0x97: OWNER, 0xc0: BLOCK, 0xc8: PANIC, 0xdf: BLOCK, 0xe7: PANIC,
             0xf3: STORES, 0x10a: OWNER, 0x118: STORES, 0x12f: OWNER,
             0x137: RESUME, 0x13d: PANIC},
    RX: {8: CLOSE, 0x1a: QUEUE, 0x38: COUNTER, 0x5a: QUEUE, 0x71: COUNTER,
         0x79: RESUME, 0x7f: PANIC, 0x85: PANIC},
    STORES: {0x15: TX, 0x33: BLOCK, 0x55: BLOCK, 0x5d: RESUME, 0x63: PANIC},
}
LENGTH = {WORKER: 321, RX: 137, STORES: 103}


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


def extract(folder, short=False):
    obj = ELFFile(io.BytesIO((folder/"rpc.o").read_bytes()))
    names = {}
    for a, label in [(WORKER, "worker.."), (RX, "Receiver$"), (STORES, "Stores$")]:
        sym, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
                if "drop_in_place$LT$rpc.."+label in s.name]
        sec = obj.get_section(sym["st_shndx"])
        check(sec.name == ".text."+sym.name and sym["st_info"]["type"] == "STT_FUNC"
              and not sym["st_value"] and sec["sh_size"] == sym["st_size"], sym.name)
        names[a] = sym.name
    vt, = [s for s in obj.iter_sections() if s.name.startswith(".data.rel.ro.")
           and s["sh_size"] == 32 and any(n == ".text."+names[WORKER] for _, _, n in relocs(obj, s))]
    links = [(r["r_offset"], r["r_info_type"], r["r_addend"], n) for r, _, n in relocs(obj, vt)]
    check(len(links) == 2 and links[0] == (0, 1, 0, ".text."+names[WORKER])
          and links[1][:3] == (24, 1, 0) and links[1][3].startswith(".text._ZN3rpc6worker"), links)
    poll = obj.get_section_by_name(links[1][3])
    if short:
        return vt.data(), obj.get_section_by_name(".text."+names[WORKER]).data()
    results, slow = {}, {}
    for a, name in names.items():
        sec = obj.get_section_by_name(".text."+name)
        body = sec.data()
        rows = []
        for r, _, n in relocs(obj, sec):
            off = r["r_offset"]
            dest = SITES[a][off]
            kind = 9 if dest in SLOTS else 4
            if dest in names:
                check(n == ".text."+names[dest], n)
            elif dest == CLOSE:
                check("rpc..Inbox" in n and "Drop$GT$4drop" in n, n)
            elif dest == RESUME:
                check(n == "_Unwind_Resume", n)
            elif dest == PANIC:
                check("panic_in_cleanup" in n, n)
            else:
                check("Arc" in n and "drop_slow" in n and slow.setdefault(dest, n) == n, n)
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
    check(len(set(slow.values())) == 5, slow)
    return results, vt.data(), poll.data()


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
    check(index[0x4faf560]["end"] == POLL and index[POLL]["end"] == 0x4faffc1
          and CLOSE in index, "adjacent functions")
    for pc, opcode, end in [(0x4faf71d, "488d35", 0x91998a), (0x4faf82c, "488d3d", 0x919994),
                            (0x4faf833, "4c8d05", VT), (0x4faf8f9, "488d35", VT),
                            (0x4faf932, "e8", WORKER), (0x4faf94b, "e8", STORES),
                            (0x4fafa2d, "488d3d", 0x649fa88)]:
        op = bytes.fromhex(opcode)
        raw = read(pc, len(op)+4)
        check(raw.startswith(op) and destination(raw, pc, len(op)) == end, hex(pc))
        print(hex(pc), raw.hex(), "->", hex(end))
    check(read(0x91998a, 29) == b"rpc updateconsensus rpc store", "worker labels")
    check(read(0x4faf9d7, 7) == bytes.fromhex("0fb68780000000"), "poll state")
    builds, vt, poll = extract(folder/"first/regular")
    check((builds, vt, poll) == extract(folder/"second/regular"), "rebuild")
    check(vt == read(VT, 32) == struct.pack("<4Q", 0, 136, 8, 0), "future vtable")
    print("vtable", hex(VT), vt.hex(), "node/src/consensus/rpc.rs 108:60")
    print("unmatched poll", hex(POLL), len(poll), sha(poll), 1537, sha(read(POLL, 1537)))
    small, control = extract(folder/"first/short", True)
    check((small, control) == extract(folder/"second/short", True), "control rebuild")
    check(small == struct.pack("<4Q", 0, 128, 8, 0) and len(control) == 318
          and control[7:11] == bytes.fromhex("0fb64778"), "short gate control")
    print("short gate", small.hex(), len(control), control[:11].hex(), sha(control))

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
        records.append(dict(start=a, end=a+size, fde=fde, units=1,
                            symbol=name, source_offset=len(bodies), source_body_sha256=sha(body),
                            target_body_sha256=sha(target), relocations=rows, comparison=stats))
        bodies.extend(body)
    doc = dict(target="node115", sha256=SHA, records=records)
    for filename, raw in [("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", bodies)]:
        if write:
            (HERE/filename).write_bytes(raw)
        check((HERE/filename).read_bytes() == raw, filename)
    print("PASS RPC worker drop and two existing cleanup helpers, checked 561 low-bit mutations")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base+"/bodies.bin", base+"/census.json"
    windows = []
    for i, (va, what) in enumerate([(WORKER, "Consensus RPC store worker future drop")]):
        rec = records[i]
        check(rec["start"] == va and rec["end"] == va+LENGTH[va], "candidate")
        windows.append(dict(
            id=WINDOW_PREFIX+format(va, "x"), component="consensus", target="node115",
            label=f"{what} ({hex(va)})",
            start=va, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
            source=dict(path=path, encoding="binary", offset=rec["source_offset"],
                        length=LENGTH[va], body_sha256=rec["source_body_sha256"]),
            source_kind="Rust 1.95.0 async worker drop reconstruction",
            boundary_basis="Complete node #115 .text FDE and STT_FUNC, RPC constructor and Future vtable xrefs",
            evidence=report, relocations=dict(path=report, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, report: census_sha})


if __name__ == "__main__":
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
