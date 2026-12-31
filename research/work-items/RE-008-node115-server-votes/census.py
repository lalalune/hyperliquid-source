"""RE-008 #3926. Check the two server map and optional certificate drops."""
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "server_links", Path("research/work-items") / "RE-008-node115-server-links/census.py")
links = importlib.util.module_from_spec(spec)
spec.loader.exec_module(links)
ROOT, SHA, check, sha = links.ROOT, links.SHA, links.check, links.sha
destination = links.destination
WINDOW_PREFIX = "node115-re008-server-votes-"
# target, certificate cleanup, parent FDE, parent calls, server FDE, server call, stack slot
CASES = (
    (0x2ab8580, 0x2ab37b0, 0x2a95520, (0x2a95677, 0x2a95a66), 0x2af0660, 0x2af3d60, 0x2510),
    (0x2c9c8e0, 0x2c98b20, 0x2c83b40, (0x2c83c97, 0x2c84086), 0x2cbbbe0, 0x2cbf0d8, 0x2170),
)
TREE = ("BTreeMap", 0x24762d0)
SLICE = ("probe..Timeout$RP$$u5d", 0x24acd80)
PANIC = ("panic_in_cleanup", 0x64df4c0)
FREE = ("_rjem_sdallocx", 0x64df4a0)
UNWIND = ("_Unwind_Resume", 0x63f0a50)
GOT = {FREE[1]: 0x635de30, PANIC[1]: 0x1680cab}


def extract(folder, pattern="drop_in_place$LT$probe..Votes$GT$17h"):
    files = list(folder.glob("probe.probe.*.o"))
    path, = [p for p in files if any(pattern in sym.name and sym["st_size"] for sym in
             ELFFile(io.BytesIO(p.read_bytes())).get_section_by_name(".symtab").iter_symbols())]
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    syms = obj.get_section_by_name(".symtab")
    functions = {s.name: s for s in syms.iter_symbols()
                 if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]}
    name, = [n for n in functions if pattern in n]
    sym = functions[name]
    sec = obj.get_section(sym["st_shndx"])
    check(sec.name == ".text."+name and sym["st_value"] == 0
          and sec["sh_size"] == sym["st_size"], "whole STT_FUNC")
    rows = {}
    for r in obj.get_section_by_name(".rela"+sec.name).iter_relocations():
        s = syms.get_symbol(r["r_info_sym"])
        target = s.name or obj.get_section(s["st_shndx"]).name.removeprefix(".text.")
        off = r["r_offset"]
        check(off not in rows, "duplicate relocation")
        rows[off] = dict(offset=off, type=r["r_info_type"], width=4,
                         symbol=target, addend=r["r_addend"])
        if target in functions:
            rows[off]["source_helper_bytes"] = functions[target]["st_size"]
    return name, sec.data(), rows, links.frame_records(obj, name)


def check_frame(frames, fde, read):
    cie, frame, lsda = frames
    tc_bytes = read(fde["cie"], len(cie))
    tf = read(fde["fde"], 4+int.from_bytes(read(fde["fde"], 4), "little"))
    check(tc_bytes[:19]+tc_bytes[23:] == cie[:19]+cie[23:] and frame[12:17] == tf[12:17]
          and frame[21:].rstrip(b"\0") == tf[21:].rstrip(b"\0"), "CFI")
    check(read(fde["lsda"], len(lsda)) == lsda, "LSDA")
    print(hex(fde["fde"]), "CFI", tf[21:].hex(), hex(fde["lsda"]), "LSDA", lsda.hex())


def run(folder, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "wrong target")
    print("RE-008 #3926 Linux x86-64 node #115", SHA)
    elf = ELFFile(io.BytesIO(data))

    def read(a, n):
        start, = elf.address_offsets(a, n)
        return data[start:start+n]

    index = {f["start"]: f for f in links.fde_extents.eh_frame_records(data)[1]}
    text = elf.get_section_by_name(".text")
    locations = {0x2af0660: (0x2af22b9, 0x64482c8, 0x2af45e1),
                 0x2cbbbe0: (0x2cbd98c, 0x644e4d0, 0x2cbfc3f)}
    slots = GOT | {slot: 0x432bae for _, slot, _ in locations.values()}
    check({a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if a in slots and t == 8} == slots, "GOT and Locations")
    check(read(0x432bae, 28) == b"node/src/consensus/server.rs", "path")
    stub = read(UNWIND[1], 6)
    slot = destination(stub, UNWIND[1], 2)
    plt = elf.get_section_by_name(".rela.plt")
    r, = [r for r in plt.iter_relocations() if r["r_offset"] == slot]
    check(stub[:2] == b"\xff\x25" and r["r_info_type"] == 7
          and elf.get_section(plt["sh_link"]).get_symbol(r["r_info_sym"]).name == UNWIND[0], "PLT")
    name, body, rows, frames = first = extract(folder/"first")
    check(first == extract(folder/"second"), "two builds")
    negative = extract(folder/"negative")[1]
    print(name, len(body), sha(body), "threshold 225", len(negative), sha(negative))
    check(len(body) == 294 and len(negative) == 471, "extent control")
    records = []
    for va, tc, parent, calls, server, call, stack in CASES:
        fde = index[va]
        check(text["sh_addr"] <= va < fde["end"] == va+294 <= text["sh_addr"]+text["sh_size"]
              and index[parent]["end"] == parent+1604, "FDEs")
        loc, slot, end = locations[server]
        lea = read(loc, 7)
        check(index[server]["end"] == end and server <= loc < call < end-4
              and lea[:3] == bytes.fromhex("488d0d") and destination(lea, loc, 3) == slot
              and struct.unpack("<QII", read(slot+8, 16)) == (28, 217, 45), "server Location")
        print(hex(server), hex(end), hex(loc), "server.rs:217:45")
        for pc, dest, arg in [(call, parent, bytes.fromhex("488dbc24")+struct.pack("<I", stack)),
                              *((addr, va, bytes.fromhex("488dbb18080000")) for addr in calls)]:
            code = read(pc, 5)
            check((pc == call or parent <= pc < parent+1600) and read(pc-len(arg), len(arg)) == arg
                  and code[0] == 0xe8 and destination(code, pc, 1) == dest, "incoming call")
            print(hex(pc), arg.hex(), code.hex(), "->", hex(dest))
        check(read(TREE[1]+0xc4, 9) == bytes.fromhex("4869542418e0000000")
              and read(SLICE[1]+0x57, 7) == bytes.fromhex("4969cef8000000")
              and read(tc+0xd4, 4) == bytes.fromhex("486bf068"), "helper strides")
        for pc, dest in [(SLICE[1]+0xe6, 0x2448aa0), (tc+0x96, 0x2448aa0),
                         (TREE[1]+0x68, 0x244f590), (TREE[1]+0xb1, 0x244f590)]:
            op = read(pc, 5)
            check(op[0] == 0xe8 and destination(op, pc, 1) == dest, "helper call")
            print(hex(pc), op.hex(), "->", hex(dest))
        kept = ("probe..Kept", tc)
        sites = {0x29: TREE, 0x7c: SLICE, 0x87: SLICE, 0x9e: FREE, 0xcd: kept, 0xe0: SLICE,
                 0xf7: FREE, 0xff: PANIC, 0x114: kept, 0x11c: UNWIND, 0x122: PANIC}
        target = read(va, len(body))
        check(list(rows) == list(sites), "relocation offsets")
        predicted = bytearray(body)
        fields = []
        for i, (stem, addr) in sites.items():
            row = dict(rows[i], endpoint=hex(addr))
            check(stem in row["symbol"] and row["type"] == (9 if addr in GOT else 4)
                  and row["addend"] == -4 and body[i:i+4] == bytes(4), row)
            if addr in GOT:
                row["resolved"] = hex(GOT[addr])
            elif addr != UNWIND[1]:
                row["target_helper_bytes"] = index[addr]["end"]-addr
            struct.pack_into("<i", predicted, i, addr+row["addend"]-va-i)
            print(hex(i), row["symbol"], hex(addr), row.get("resolved", ""),
                  row.get("source_helper_bytes", "-"), row.get("target_helper_bytes", "-"))
            fields.append(row)
        stats = links.byte_progress.compare(body, target, fields)
        print(hex(va), hex(va+294), sha(target), stats, "placed", sha(predicted))
        check(predicted == target and links.compare(body, target, rows, va, sites), "placement")
        check_frame(frames, fde, read)
        wrong = dict(sites)
        wrong[0xcd] = ("probe..Kept", next(c[1] for c in CASES if c[0] != va))
        check(not links.compare(body, target, rows, va, wrong), "swapped cleanup")
        for bad in (target[:-1], target+b"\0"):
            check(not links.compare(body, bad, rows, va, sites), "length")
        for i in range(len(target)):
            bad = bytearray(target)
            bad[i] ^= 1
            check(not links.compare(body, bad, rows, va, sites), i)
        records.append(dict(start=va, end=va+294, fde=fde, symbol=name, source_offset=0,
                            target_body_sha256=sha(target), source_body_sha256=sha(body),
                            parent=parent, calls=calls, comparison=stats, relocations=fields))
    index_slice = SLICE[1]
    pattern = "probe..Timeout$RP$$u5d"
    sliced = extract(folder/"first/slice", pattern)
    check(sliced == extract(folder/"second/slice", pattern), "slice build drift")
    name, extra, rows, frames = sliced
    negative = extract(folder/"negative/slice", pattern)[1]
    print("slice", name, len(extra), sha(extra), "one unit", len(negative), sha(negative))
    check(len(extra) == 311 and len(negative) == 937, "slice control")
    check(name == records[0]["relocations"][1]["symbol"], "same slice specialization")
    step = ("10dying_next", 0x2448aa0)
    element = ("probe..Timeout$RP$$GT", 0x24ac460)
    sites = {0xc2: FREE, 0xe7: step, 0x120: element, 0x12d: UNWIND, 0x133: PANIC}
    check(list(rows) == list(sites), "slice relocations")
    predicted = bytearray(extra)
    for i, (stem, addr) in sites.items():
        row = rows[i]
        check(stem in row["symbol"] and row["type"] == (9 if addr in GOT else 4)
              and row["addend"] == -4 and extra[i:i+4] == bytes(4), row)
        row["endpoint"] = hex(addr)
        struct.pack_into("<i", predicted, i, addr-4-index_slice-i)
        print(hex(i), row["symbol"], hex(addr))
    fde = index[index_slice]
    check(text["sh_addr"] <= index_slice < fde["end"] == index_slice+311
          <= text["sh_addr"]+text["sh_size"], "slice extent")
    target = read(index_slice, 311)
    stats = links.byte_progress.compare(extra, target, rows.values())
    check(target == predicted and links.compare(extra, target, rows, index_slice, sites), "slice")
    print(hex(index_slice), hex(fde["end"]), sha(target), stats, "placed", sha(predicted))
    check_frame(frames, fde, read)
    for bad in (target[:-1], target+b"\0"):
        check(not links.compare(extra, bad, rows, index_slice, sites), "slice length")
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        check(not links.compare(extra, bad, rows, index_slice, sites), i)
    records.append(dict(start=index_slice, end=fde["end"], fde=fde, symbol=name, source_offset=len(body),
                        target_body_sha256=sha(target), source_body_sha256=sha(extra),
                        comparison=stats, relocations=list(rows.values())))
    body += extra
    doc = dict(target="node115", sha256=SHA, records=records)
    for filename, raw in [("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", body)]:
        path = HERE/filename
        if write:
            path.write_bytes(raw)
        check(path.read_bytes() == raw, filename)
    print("PASS two builds, two 294-byte FDEs and 311-byte slice, 899 mutations, two wrong certificate destinations")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base+"/bodies.bin", base+"/census.json"
    windows = []
    for i, (rec, case) in enumerate(zip(records[:2], CASES, strict=True)):
        va = case[0]
        check(rec["start"] == va and rec["end"] == va+294, "candidate")
        windows.append(dict(
            id=WINDOW_PREFIX+format(va, "x"), component="consensus", target="node115",
            label=f"Server drop of 248-byte-entry map and optional certificate ({hex(va)})",
            start=va, end=va+294, target_body_sha256=rec["target_body_sha256"],
            source=dict(path=path, encoding="binary", offset=0, length=294, body_sha256=rec["source_body_sha256"]),
            source_kind="Rust 1.95.0 ThinLTO first-party composite drop",
            boundary_basis="Complete node #115 FDE and STT_FUNC, server and both parent call edges",
            evidence=report, relocations=dict(path=report, pointer=["records", i, "relocations"])))
    rec, = records[2:]
    check(rec["start"] == SLICE[1] and rec["end"] == SLICE[1]+311, "slice candidate")
    windows.append(dict(
        id=WINDOW_PREFIX+"24acd80", component="consensus", dependency="rust-core", target="node115",
        label="Server map release of a slice of 248-byte entries (0x24acd80)",
        start=rec["start"], end=rec["end"], target_body_sha256=rec["target_body_sha256"],
        source=dict(path=path, encoding="binary", offset=294, length=311, body_sha256=rec["source_body_sha256"]),
        source_kind="Rust 1.95.0 ThinLTO slice drop",
        boundary_basis="Whole node #115 FDE and Rust STT_FUNC with three edges in each map drop",
        evidence=report, relocations=dict(path=report, pointer=["records", 2, "relocations"])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, report: census_sha})


if __name__ == "__main__":
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
