"""RE-008 #3926. Two consensus server specializations of alloc::fmt::format."""
import io
import json
from pathlib import Path
from hashlib import sha256
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-re008-server-render-"
# VA, caller extent, Location LEA and record, call, stack slots for value, args and result
CASES = (
    (0x2a5dc30, 0x2af0660, 0x2af45e1, 0x2af22b9, 0x64482c8, 0x2af388d, 0x20c0, 0x2510, 0x5f0),
    (0x2b7b7a0, 0x2cbbbe0, 0x2cbfc3f, 0x2cbd98c, 0x644e4d0, 0x2cbeeeb, 0x608, 0x2170, 0x6a0),
)
TEMPLATE = 0x43b857
SITES = {
    0x10: (2, ".Lanon.", TEMPLATE),
    0x1e: (9, "format_inner", 0x64df6e8),
    0x2f: (9, "_rjem_malloc", 0x64df480),
    0x3e: (2, ".Lanon.", TEMPLATE),
    0x4a: (9, "memcpy", 0x64df508),
    0x74: (9, "handle_error", 0x64df498),
}
BINDINGS = {0x64df6e8: 0x141e3a0, 0x64df480: 0x6355830, 0x64df498: 0x141e264,
            0x64482c8: 0x432bae, 0x644e4d0: 0x432bae, 0x64dfc28: 0x1457050}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return sha256(data).hexdigest()


def u32(b, i):
    return struct.unpack_from("<I", b, i)[0]


def destination(b, pc, i):
    return pc + i + 4 + struct.unpack_from("<i", b, i)[0]


def extract(folder):
    path, = folder.glob("probe.probe.*.o")
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    syms = obj.get_section_by_name(".symtab")
    func, = [s for s in syms.iter_symbols() if "6render17h" in s.name and s["st_size"]]
    sec = obj.get_section(func["st_shndx"])
    check(func["st_info"]["type"] == "STT_FUNC" and func["st_value"] == 0
          and sec.name == ".text."+func.name and func["st_size"] == sec["sh_size"] == 120, "symbol")
    rows, literals = [], []
    for r in obj.get_section_by_name(".rela"+sec.name).iter_relocations():
        symbol = syms.get_symbol(r["r_info_sym"])
        off = r["r_offset"]
        kind, stem, endpoint = SITES[off]
        check(kind == r["r_info_type"] and stem in symbol.name and r["r_addend"] == -4
              and sec.data()[off:off+4] == bytes(4), symbol.name)
        if kind == 2:
            data = obj.get_section(symbol["st_shndx"]).data()
            start = symbol["st_value"]
            literals.append(data[start:start+symbol["st_size"]])
        rows.append(dict(offset=off, type=kind, width=4, addend=-4,
                         symbol=symbol.name, endpoint=hex(endpoint)))
    check([r["offset"] for r in rows] == list(SITES) and literals[0] == literals[1], "fields")
    pc, = [r["r_offset"] for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
           if syms.get_symbol(r["r_info_sym"])["st_shndx"] == func["st_shndx"]
           and r["r_info_type"] == 2 and r["r_addend"] == 0]
    frames = obj.get_section_by_name(".eh_frame").data()
    cie = pc-4-u32(frames, pc-4)
    check(obj.get_section_by_name(".gcc_except_table."+func.name) is None, "unexpected LSDA")
    return (func.name, sec.data(), rows, literals[0], frames[cie:cie+4+u32(frames, cie)],
            frames[pc-8:pc-4+u32(frames, pc-8)])


def run(folder, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "target")
    print("RE-008 #3926 Linux x86-64 node #115", SHA)
    elf = ELFFile(io.BytesIO(data))

    def read(va, size):
        offset, = elf.address_offsets(va, size)
        return data[offset:offset+size]

    index = {r["start"]: r for r in fde_extents.eh_frame_records(data)[1]}
    name, body, rows, literal, cie, frame = first = extract(folder/"first")
    check(first == extract(folder/"second"), "build drift")
    neg = extract(folder/"negative")
    print(name, sha(body), "CFI", frame[12:].hex())
    print("template", hex(TEMPLATE), literal.hex(), "negative", neg[3].hex(),
          "negative text equal", neg[1] == body)
    check(literal == read(TEMPLATE, 2) == b"\xc0\0" and neg[3] == b"\x01x\xc0\0"
          and neg[1] == body, "template control")
    rel = elf.get_section_by_name(".rela.dyn")
    slots = {a: (t, v) for a, t, v in struct.iter_unpack("<QQq", rel.data())
             if a in BINDINGS or a == 0x64df508}
    for slot, addr in BINDINGS.items():
        check(slots[slot] == (8, addr), "relative")
        print(hex(slot), "RELATIVE", hex(addr))
    t, v = slots[0x64df508]
    check(t & 0xffffffff == 6 and v == 0 and
          elf.get_section(rel["sh_link"]).get_symbol(t >> 32).name == "memcpy", "memcpy")
    print("0x64df508 GLOB_DAT memcpy")
    check(read(0x432bae, 28) == b"node/src/consensus/server.rs", "path")
    check(index[0x2600610]["end"] == 0x2600688, "callback")
    records = []
    text = elf.get_section_by_name(".text")
    for va, caller, stop, lea, slot, call, value, args, result in CASES:
        fde = index[va]
        check(text["sh_addr"] <= va < fde["end"] == va+120 <= text["sh_addr"]+text["sh_size"]
              and index[caller]["end"] == stop and caller <= lea < call-50 < call < stop-4, "bounds")
        loc = read(lea, 7)
        check(loc[:3] == bytes.fromhex("488d0d") and destination(loc, lea, 3) == slot
              and struct.unpack("<QII", read(slot+8, 16)) == (28, 217, 45), "Location")
        message = b"failed to validate hardfork version: "
        check(read(0x43bcbc, 40) == bytes([len(message)])+message+literal, "inner format string")
        error, inner = (0x90, 0x150) if caller == 0x2af0660 else (0xa0, 0x140)
        prefix = read(call-120, 70)
        expected = (bytes.fromhex("48898424") + struct.pack("<I", error)
                    + bytes.fromhex("488d8424") + struct.pack("<I", error)
                    + bytes.fromhex("48898424") + struct.pack("<I", inner)
                    + bytes.fromhex("488b05") + struct.pack("<i", 0x64dfc28-(call-89))
                    + bytes.fromhex("48898424") + struct.pack("<I", inner+8)
                    + bytes.fromhex("488d05") + struct.pack("<i", 0x43bcbc-(call-74))
                    + bytes.fromhex("48898424") + struct.pack("<I", value)
                    + bytes.fromhex("488d8424") + struct.pack("<I", inner)
                    + bytes.fromhex("48898424") + struct.pack("<I", value+8))
        check(prefix == expected, "inner argument and template")
        print(hex(call-120), prefix.hex(), "template 0x43bcbc", message)
        site = read(call-50, 55)
        check(site == struct.pack("<4sI4sI3si4sI4sI4sI4si", bytes.fromhex("488d8424"), value,
                                  bytes.fromhex("48898424"), args, bytes.fromhex("488d05"),
                                  0x2600610-(call-27), bytes.fromhex("48898424"), args+8,
                                  bytes.fromhex("488dbc24"), result, bytes.fromhex("4c8db424"),
                                  args, bytes.fromhex("4c89f6e8"), va-(call+5)), "caller setup")
        print(hex(caller), hex(stop), hex(lea), "server.rs:217:45", hex(call), site.hex())
        target = read(va, 120)
        placed = bytearray(body)
        for r in rows:
            off, end = r["offset"], int(r["endpoint"], 16)
            check(destination(target, va, off) == end, "different destination")
            struct.pack_into("<i", placed, off, end+r["addend"]-va-off)
            print(hex(va+off), r["type"], r["symbol"], hex(end))
        stats = byte_progress.compare(body, target, rows)
        check(stats["relocation_qualified"] and placed == target, stats)
        print(hex(va), hex(va+120), sha(target), stats, "placed", sha(placed))
        frame_va = fde["fde"]
        tf = read(frame_va, u32(read(frame_va, 4), 0)+4)
        check(fde["lsda"] is None and read(fde["cie"], len(cie)) == cie and
              tf[12:].rstrip(b"\0") == frame[12:].rstrip(b"\0"), "unwind")
        def agrees(candidate):
            return (len(candidate) == len(body)
                    and byte_progress.compare(body, candidate, rows)["relocation_qualified"]
                    and all(destination(candidate, va, off) == end for off, (_, _, end) in SITES.items()))
        check(agrees(target) and not agrees(target[:-1]) and not agrees(target+b"\0"), "extent")
        for i in range(120):
            bad = bytearray(target)
            bad[i] ^= 1
            check(not agrees(bad), i)
        records.append(dict(start=va, end=va+120, fde=fde, caller=caller, call=call, symbol=name,
                            source_offset=0, source_body_sha256=sha(body), target_body_sha256=sha(target),
                            comparison=stats, relocations=rows))
    doc = dict(target="node115", sha256=SHA, template=literal.hex(), records=records)
    for filename, raw in [("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", body)]:
        path = HERE/filename
        if write:
            path.write_bytes(raw)
        check(path.read_bytes() == raw, filename)
    print("PASS two builds, one specialization, two full FDEs, 240 bit flips and template control")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base+"/bodies.bin", base+"/census.json"
    windows = []
    for i, (rec, case) in enumerate(zip(records, CASES, strict=True)):
        va = case[0]
        check(rec["start"] == va and rec["end"] == va+120, "candidate")
        windows.append(dict(
            id=WINDOW_PREFIX+format(va, "x"), component="consensus", dependency="rust-alloc",
            target="node115", label=f"Server single-argument alloc::fmt::format ({hex(va)})",
            start=va, end=va+120, target_body_sha256=rec["target_body_sha256"],
            source=dict(path=path, encoding="binary", offset=0, length=120, body_sha256=bodies_sha),
            source_kind="Rust 1.95.0 alloc specialization with tikv-jemallocator",
            boundary_basis="Complete node #115 .text FDE and STT_FUNC with distinct consensus server caller",
            evidence=report, relocations=dict(path=report, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, report: census_sha})


if __name__ == "__main__":
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
