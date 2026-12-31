"""RE-008 / #3926. Statically verify the listener's rejected-event release."""
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "server_links", HERE.parent / "RE-008-node115-server-links/census.py")
links = importlib.util.module_from_spec(spec)
spec.loader.exec_module(links)
ROOT, SHA, check, sha = links.ROOT, links.SHA, links.check, links.sha
destination = links.destination
WINDOW_PREFIX = "node115-re008-listener-event-"
EVENT, DELIVERY, ROWS = 0x2c995f0, 0x230c050, 0x22fdb10
TABLE = 0x60b66c
ARC = ("9drop_slow", 0x64e4cb8)
FREE = ("_rjem_sdallocx", 0x64df4a0)
PANIC = ("panic_in_cleanup", 0x64df4c0)
UNWIND = ("_Unwind_Resume", 0x63f0a50)
HEADER = ("probe..Payload", 0x2313280)
VECTOR = ("Vec$LT$messages..Row", ROWS)
GOT = {ARC[1]: 0x5a8e7c0, FREE[1]: 0x635de30, PANIC[1]: 0x1680cab}
CASES = {
    EVENT: ("drop_in_place$LT$probe..Event$GT$17h", 622, {
        0x64: HEADER, 0x77: VECTOR, 0x9b: ARC, 0xc0: (".rodata.", TABLE), 0xe1: ARC,
        0x11b: FREE, 0x124: ("messages..Parent", 0x2c9cbf0), 0x132: ("messages..Tc", 0x2c98b20),
        0x187: ("messages..Status", 0x2cab640), 0x1a2: FREE, 0x1d7: ("10dying_next", 0x2448aa0),
        0x1fd: FREE, 0x218: VECTOR, 0x220: PANIC, 0x240: ("probe..Delivery", DELIVERY),
        0x25c: FREE, 0x264: UNWIND, 0x26a: PANIC}),
    DELIVERY: ("drop_in_place$LT$probe..Delivery$GT$17h", 66, {
        8: HEADER, 30: VECTOR, 48: VECTOR, 56: UNWIND, 62: PANIC}),
    ROWS: ("Vec$LT$messages..Row$GT$$GT$17h", 256, {
        0x34: ARC, 0x88: FREE, 0xbb: FREE, 0xc4: UNWIND, 0xfc: PANIC}),
}


def extract(folder):
    result = {}
    for path in sorted(folder.glob("probe.probe.*.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            name = sym.name
            if not sym["st_size"] or sym["st_info"]["type"] != "STT_FUNC":
                continue
            for va, (pattern, size, _) in CASES.items():
                if pattern not in name:
                    continue
                sec = obj.get_section(sym["st_shndx"])
                check(va not in result and sec.name == ".text." + name and not sym["st_value"]
                      and sym["st_size"] == size == sec["sh_size"], name)
                rel = obj.get_section_by_name(".rela" + sec.name)
                rows = []
                for r in rel.iter_relocations():
                    s = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
                    symbol = s.name or obj.get_section(s["st_shndx"]).name
                    rows.append(dict(offset=r["r_offset"], width=4, type=r["r_info_type"],
                                     addend=r["r_addend"], symbol=symbol))
                table = []
                if va == EVENT:
                    ro = obj.get_section_by_name(".rodata." + name)
                    check(ro.data() == bytes(24), "jump table")
                    rel = obj.get_section_by_name(".rela" + ro.name)
                    for r in rel.iter_relocations():
                        s = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
                        check(r["r_info_type"] == 2 and r["r_offset"] == 4*len(table)
                              and s["st_shndx"] == sym["st_shndx"] and not s["st_value"], "table RELA")
                        table.append(r["r_addend"] - r["r_offset"])
                result[va] = (name, sec.data(), rows, links.frame_records(obj, name), table)
    check(result.keys() == CASES.keys(), "incomplete build")
    return result


def verify(va, obj, read, index):
    name, body, rows, frames, table = obj
    _, size, sites = CASES[va]
    target = read(va, size)
    fde = index[va]
    check(fde["end"] == va+size and [r["offset"] for r in rows] == list(sites), "bounds/fields")
    predicted = bytearray(body)
    print(hex(va), hex(va+size), name, "object", sha(body), "target", sha(target))
    for r in rows:
        i = r["offset"]
        stem, endpoint = sites[i]
        kind = 9 if endpoint in GOT else 2 if endpoint == TABLE else 4
        check(stem in r["symbol"] and r["type"] == kind and r["addend"] == -4
              and body[i:i+4] == bytes(4), r)
        if kind == 4 and endpoint != UNWIND[1]:
            r["target_helper_bytes"] = index[endpoint]["end"] - endpoint
        if kind == 9:
            r["resolved"] = hex(GOT[endpoint])
        if kind == 2:
            check(r["symbol"] == ".rodata." + name, "different jump table")
        struct.pack_into("<i", predicted, i, endpoint+r["addend"]-va-i)
        check(destination(target, va, i) == endpoint, "unexpected destination")
        r["endpoint"] = hex(endpoint)
        print(hex(i), kind, r["symbol"], hex(endpoint), r.get("resolved", "direct or data"))
    stats = links.byte_progress.compare(body, target, rows)
    check(stats["relocation_qualified"] and predicted == target, stats)
    print(stats, "placed", sha(predicted))
    if va == EVENT:
        check(len(table) == 6 and all(0 <= x < size for x in table), "table size")
        raw = struct.pack("<6i", *(va+x-TABLE for x in table))
        check(raw == read(TABLE, 24), "wrong switch destinations")
        print("switch", hex(TABLE), raw.hex(), [hex(va+x) for x in table])
        for i in range(6):
            bad = bytearray(raw)
            bad[4*i] ^= 1
            check(bad != read(TABLE, 24), "switch mutation")
    cie, frame, lsda = frames
    tc = read(fde["cie"], len(cie))
    tf = read(fde["fde"], 4+int.from_bytes(read(fde["fde"], 4), "little"))
    check(tc[:19]+tc[23:] == cie[:19]+cie[23:] and frame[12:17] == tf[12:17]
          and frame[21:].rstrip(b"\0") == tf[21:].rstrip(b"\0"), "CFI")
    check(read(fde["lsda"], len(lsda)) == lsda, "exception table")
    print("FDE", hex(fde["fde"]), "CFI", tf[21:].hex(), "LSDA", hex(fde["lsda"]), lsda.hex())
    def agrees(candidate):
        return len(candidate) == size and links.byte_progress.compare(
            body, candidate, rows)["relocation_qualified"] and all(
                destination(candidate, va, k) == dest for k, (_, dest) in sites.items())
    check(agrees(target) and not agrees(target[:-1]) and not agrees(target+b"\xcc"), "length")
    for i in range(size):
        bad = bytearray(target)
        bad[i] ^= 1
        check(not agrees(bad), i)
    print("rejected short, long and", size, "one-bit mutations")
    return dict(start=va, end=va+size, fde=fde, symbol=name, target_body_sha256=sha(target),
                source_body_sha256=sha(body), comparison=stats, relocations=rows,
                switch_offsets=table, cfi_hex=tf[21:].hex(), lsda_hex=lsda.hex())


def run(folder, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "wrong node")
    print("RE-008 #3926 Linux x86-64 node #115", SHA)
    elf = ELFFile(io.BytesIO(data))

    def read(a, n):
        start, = elf.address_offsets(a, n)
        return data[start:start+n]

    index = {r["start"]: r for r in links.fde_extents.eh_frame_records(data)[1]}
    text = elf.get_section_by_name(".text")
    for a in CASES:
        check(text["sh_addr"] <= a < index[a]["end"] <= text["sh_addr"]+text["sh_size"], ".text")
    got = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if t == 8 and a in (*GOT, 0x6448250)}
    check(got == GOT | {0x6448250: 0x432bae}, "GOT and Location")
    stub = read(UNWIND[1], 6)
    slot = destination(stub, UNWIND[1], 2)
    plt = elf.get_section_by_name(".rela.plt")
    r, = [r for r in plt.iter_relocations() if r["r_offset"] == slot]
    check(stub[:2] == b"\xff\x25" and r["r_info_type"] == 7
          and elf.get_section(plt["sh_link"]).get_symbol(r["r_info_sym"]).name == UNWIND[0], "PLT")
    check(index[0x2af8be0]["end"] == 0x2af9c09 and index[0x2ceda40]["end"] == 0x2cedc4d,
          "listener/send FDE")
    args = read(0x2af93a7, 15)
    check(args[:3] == b"\x48\x8d\x15" and destination(args, 0x2af93a7, 3) == 0x6448250
          and args[7:] == bytes.fromhex("488db42480020000")
          and read(0x432bae, 28) == b"node/src/consensus/server.rs"
          and struct.unpack("<QII", read(0x6448258, 16)) == (28, 613, 50), "listener argument")
    print("server.rs:613:50", args.hex(), "Location", hex(0x6448250))
    for pc, addr in [(0x2af93b6, 0x2ceda40), (0x2cedc15, EVENT), (0x2cedc3a, EVENT)]:
        code = read(pc, 5)
        check(code[0] == 0xe8 and destination(code, pc, 1) == addr, "incoming call")
        print(hex(pc), code.hex(), hex(addr))
    check(read(0x2cedbc7, 17) == bytes.fromhex("48b804000000000000804839c17504b005")
          and read(0x2cedc1a, 7) == bytes.fromhex("f048ff4b1031c0"), "closed-path tag and rollback")
    first = extract(folder/"first/3-2")
    check(first == extract(folder/"second/3-2"), "two-build drift")
    records = [verify(va, first[va], read, index) for va in CASES]
    records[0]["source_offset"] = 0
    check(first[EVENT][2][0]["symbol"] == first[DELIVERY][2][0]["symbol"]
          and first[EVENT][2][1]["symbol"] == ".text." + first[ROWS][0]
          and first[EVENT][2][14]["symbol"] == ".text." + first[DELIVERY][0], "helper linkage")
    body = first[EVENT][1]
    controls = {}
    for variant, count in [("3-1", 263), ("2-1", 15)]:
        _, alt, rel, _, _ = extract(folder/"first"/variant)[EVENT]
        stats = links.byte_progress.compare(alt, read(EVENT, len(alt)), rel)
        check(len(stats["non_relocation_difference_offsets"]) == count, "control changed")
        print("opt-cgu", variant, sha(alt), "nonrelocation differences", count)
        controls[variant] = dict(sha256=sha(alt), comparison=stats)
    doc = dict(target_sha256=SHA, records=records[:1], helpers=records[1:], controls=controls)
    for filename, raw in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        path = HERE/filename
        if write:
            path.write_bytes(raw)
        check(path.read_bytes() == raw, filename)
    print("PASS two builds, 3 FDEs, 944 text mutations, 6 switch mutations, one new candidate")


def build_delta(records, bodies_sha, census_sha):
    rec, = records
    check(rec["start"] == EVENT and rec["end"] == EVENT+622, "unexpected candidate")
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base+"/bodies.bin", base+"/census.json"
    window = dict(
        id=WINDOW_PREFIX+"2c995f0", component="consensus", target="node115",
        label="Listener 64-byte event release with inlined boxed outbound and delivery vector drops",
        start=EVENT, end=EVENT+622, target_body_sha256=rec["target_body_sha256"],
        source=dict(path=path, encoding="binary", offset=0, length=622, body_sha256=bodies_sha),
        source_kind="first-party Rust drop glue, rustc 1.95.0 ThinLTO",
        boundary_basis="Whole node #115 FDE, STT_FUNC and both listener send cleanup edges",
        evidence=report, relocations=dict(path=report, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={path: bodies_sha, report: census_sha})


if __name__ == "__main__":
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
