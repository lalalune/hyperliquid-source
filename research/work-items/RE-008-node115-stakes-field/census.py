"""RE-008 #3926. Compare the epoch stakes field and follow the serializer calls in one build."""
import io
import json
from hashlib import sha256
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
WINDOW_PREFIX = "node115-re008-stakes-field-"
VA, END = 0x5110840, 0x5110a84
TOKEN = b"$serde_json::private::RawValue"
KEYS = {0x455fd0: TOKEN[14:], 0x4536b0: TOKEN[:16]}
SLOTS = {0x64df498: 0x141e264, 0x64df480: 0x6355830, 0x64df4a0: 0x635de30,
         0x64e0b08: 0x5c54800}
FIELDS = {
    0x38: (0x64df498, "handle_error"), 0x49: (0x64df480, "_rjem_malloc"),
    0x64: (0x64df508, "memcpy"), 0x8f: (0x64df4a0, "_rjem_sdallocx"),
    0xbe: (0x4d52510, "serde_json5value8to_value"), 0xea: (0x64df4a0, "_rjem_sdallocx"),
    0x154: (0x4ef0f40, "insert_full"), 0x1b0: (0x50f0750, "drop_in_place"),
    0x1cb: (0x455fd0, ".LCPI"), 0x1d3: (0x4536b0, ".LCPI"),
    0x200: (0x64e0b08, "Error6syntax"), 0x220: (0x64df498, "handle_error"),
    0x238: (0x64df4a0, "_rjem_sdallocx"), 0x240: (0x63f0a50, "_Unwind_Resume"),
}


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(data):
    return sha256(data).hexdigest()


def u32(b, i):
    return struct.unpack_from("<I", b, i)[0]


def endpoint(b, a, i):
    return a+i+4+struct.unpack_from("<i", b, i)[0]


def extract(folder, control=False):
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in folder.glob("*.o")]
    funcs = {s.name: (o, s) for o in objects for s in o.get_section_by_name(".symtab").iter_symbols()
             if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]}
    def function(name):
        obj, symbol = funcs[name]
        section = obj.get_section(symbol["st_shndx"])
        body = section.data()
        check(section.name == ".text."+name and not symbol["st_value"] and
              symbol["st_size"] == len(body), "STT_FUNC")
        return obj, section, body

    def relocs(section, obj):
        rel = obj.get_section_by_name(".rela"+section)
        tab = obj.get_section(rel["sh_link"])
        for r in rel.iter_relocations():
            symbol = tab.get_symbol(r["r_info_sym"])
            yield r, symbol, symbol.name or obj.get_section(symbol["st_shndx"]).name

    def calls(name, part):
        obj, section, _ = function(name)
        return [n.removeprefix(".text.") for r, _, n in relocs(section.name, obj)
                if part in n and r["r_info_type"] == 4]

    state, = calls("value", "probe..State")
    field, jailed = calls(state, "serialize_field")
    o, sec, b = function(field)
    if control:
        return b
    builder, = calls(field, "to_value")
    mapping, hard = calls(builder, "serialize_field")
    seq, = calls(hard, "collect_seq")
    check(calls(jailed, "collect_seq") == [seq], "different set iterators")
    pairs, = calls(mapping, "collect_seq")
    insert, = calls(field, "insert_full")
    drop, = calls(field, "drop_in_place")
    for name in (mapping, hard, jailed):
        check(calls(name, "insert_full") == [insert] and calls(name, "drop_in_place") == [drop],
              "inconsistent value update")
    cleanup, unwind = calls(builder, "drop_in_place")
    check(cleanup == unwind, "map drop")
    names = {0x595f490: state, 0x5110d00: jailed, 0x4d52510: builder, 0x51120f0: mapping,
             0x510f740: hard, 0x50172f0: seq, 0x4ffdd80: pairs, 0x4ef0f40: insert,
             0x50f0750: drop, 0x4df8560: cleanup}
    helpers = {}
    for dest, name in names.items():
        obj, section, raw = function(name)
        mask = []
        for r, _, n in relocs(section.name, obj):
            kind = r["r_info_type"]
            check(kind in (2, 4, 9), (name, kind))
            mask.append(dict(offset=r["r_offset"], width=4, type=kind, addend=r["r_addend"], symbol=n))
        helpers[dest] = name, raw, mask

    rows = []
    for r, symbol, n in relocs(sec.name, o):
        i = r["r_offset"]
        dest, stem = FIELDS[i]
        kind = 2 if dest in KEYS else 9 if dest in SLOTS or dest == 0x64df508 else 4
        check(stem in n and r["r_info_type"] == kind and r["r_addend"] == -4 and not u32(b, i), n)
        if kind == 2:
            start = symbol["st_value"]
            check(o.get_section(symbol["st_shndx"]).data()[start:start+16] == KEYS[dest], n)
        if dest in names:
            check(n.removeprefix(".text.") == names[dest], "wrong helper")
        rows.append(dict(offset=i, width=4, type=kind, addend=-4, symbol=n, endpoint=hex(dest)))
    check([r["offset"] for r in rows] == list(FIELDS), "RELA")
    frame = o.get_section_by_name(".eh_frame").data()
    links = {n: r["r_offset"] for r, _, n in relocs(".eh_frame", o) if r["r_info_type"] == 2 and not r["r_addend"]}
    pc = links[sec.name]
    lsda = ".gcc_except_table."+field
    cie = pc-4-u32(frame, pc-4)
    check(links[lsda] == pc+9 and links["DW.ref.rust_eh_personality"] == cie+19, "frame links")
    return (field, b, rows, helpers, frame[cie:cie+4+u32(frame, cie)],
            frame[pc-8:pc-4+u32(frame, pc-8)], o.get_section_by_name(lsda).data())


def run(folder, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "target")
    print("RE-008 #3926 Linux x86-64 node #115", SHA)
    elf = ELFFile(io.BytesIO(data))

    def read(a, n):
        off, = elf.address_offsets(a, n)
        return data[off:off+n]

    idx = {r["start"]: r for r in fde_extents.eh_frame_records(data)[1]}
    fde = idx[VA]
    text = elf.get_section_by_name(".text")
    check(text["sh_addr"] <= VA < fde["end"] == END <= text["sh_addr"]+text["sh_size"]
          and idx[0x595f490]["end"] == 0x595f649 and idx[0x4d52510]["end"] == 0x4d52680, "FDE")
    for pc, opcode, dest in [(0x595f52b, "488d35", 0x9383ef), (0x595f53a, "e8", 0x5110840),
                             (0x51108fd, "e8", 0x4d52510), (0x595f556, "e8", 0x5110d00),
                             (0x5110dd0, "e8", 0x50172f0), (0x4d525c3, "e8", 0x51120f0),
                             (0x4d525e3, "e8", 0x510f740), (0x5112269, "e8", 0x4ffdd80),
                             (0x510f806, "e8", 0x50172f0)]:
        op = bytes.fromhex(opcode)
        raw = read(pc, len(op)+4)
        check(raw.startswith(op) and endpoint(raw, pc, len(op)) == dest, hex(pc))
        print(hex(pc), raw.hex(), hex(dest))
    check(read(0x9383ef, 6) == b"stakes" and read(0x595f527, 4).hex() == "498d4e20", "parent field")
    dyn = elf.get_section_by_name(".rela.dyn")
    slots = {a: v for a, t, v in struct.iter_unpack("<QQq", dyn.data()) if a in SLOTS and t == 8}
    check(slots == SLOTS and all(a in idx for a in slots.values()), "dynamic slots")
    for a, v in slots.items():
        print(hex(a), "RELATIVE", hex(v))
    copy, = [r for r in dyn.iter_relocations() if r["r_offset"] == 0x64df508]
    check(copy["r_info_type"] == 6 and not copy["r_addend"] and
          elf.get_section(dyn["sh_link"]).get_symbol(copy["r_info_sym"]).name == "memcpy", "copy")
    print("0x64df508 GLOB_DAT memcpy")
    plt = read(0x63f0a50, 6)
    rel = elf.get_section_by_name(".rela.plt")
    jump, = [r for r in rel.iter_relocations() if r["r_offset"] == endpoint(plt, 0x63f0a50, 2)]
    check(plt[:2] == b"\xff\x25" and jump["r_info_type"] == 7 and
          elf.get_section(rel["sh_link"]).get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume", "PLT")
    for a, k in KEYS.items():
        check(read(a, len(k)) == k, k)
        print(hex(a), k)
    first = extract(folder/"first")
    check(first == extract(folder/"second"), "two builds")
    field, body, rows, helpers, cie, frame, lsda = first
    target = read(VA, END-VA)
    stats = byte_progress.compare(body, target, rows)
    check(len(body) == len(target) and stats["relocation_qualified"], stats)
    placed = bytearray(body)
    for row in rows:
        i = row["offset"]
        dest = FIELDS[i][0]
        check(endpoint(target, VA, i) == dest, i)
        struct.pack_into("<i", placed, i, dest-4-VA-i)
        print(hex(i), row["type"], row["symbol"], hex(dest))
    check(placed == target, "placed")
    print(hex(VA), hex(END), sha(body), sha(placed), stats)
    for a, (name, raw, mask) in helpers.items():
        n = idx[a]["end"]-a
        t = read(a, n)
        print("helper", hex(a), name.split(".llvm.")[0], len(raw), sha(raw), n, sha(t))
        if a in (0x595f490, 0x51120f0, 0x4ef0f40, 0x4df8560):
            check(len(raw) != n, "revisit helper")
            continue
        result = byte_progress.compare(raw, t, mask)
        check(result["relocation_qualified"], name)
        print("helper equal outside RELA", result["non_relocation_bytes"],
              [hex(r["offset"]) for r in mask])
    tc = read(fde["cie"], len(cie))
    tf = read(fde["fde"], 4+u32(read(fde["fde"], 4), 0))
    check(tc[:19]+tc[23:] == cie[:19]+cie[23:] and frame[12:17] == tf[12:17] and
          frame[21:].rstrip(b"\0") == tf[21:].rstrip(b"\0") and read(fde["lsda"], len(lsda)) == lsda,
          "unwind")
    print("CFI", frame[21:].hex(), "LSDA", lsda.hex())

    def agrees(candidate):
        return len(candidate) == len(body) and byte_progress.compare(body, candidate, rows)[
            "relocation_qualified"] and all(endpoint(candidate, VA, i) == d for i, (d, _) in FIELDS.items())

    check(agrees(target) and not agrees(target[:-1]) and not agrees(target+b"\0"), "extent controls")
    for i in range(len(body)):
        bad = bytearray(target)
        bad[i] ^= 1
        check(not agrees(bad), i)
    plain = extract(folder/"plain", True)
    check(len(plain) == 613 and not agrees(plain), "inlining control")
    print("without inline(always)", len(plain), sha(plain))
    rec = dict(start=VA, end=END, fde=fde, symbol=field, source_offset=0, source_body_sha256=sha(body),
               target_body_sha256=sha(target), relocations=rows, comparison=stats)
    doc = dict(target_sha256=SHA, records=[rec])
    for name, raw in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if write:
            (HERE/name).write_bytes(raw)
        check((HERE/name).read_bytes() == raw, name)
    print("PASS stakes adapter, 580 mutations")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base+"/bodies.bin", base+"/census.json"
    r, = records
    check((r["start"], r["end"]) == (VA, END), "adapter")
    row = dict(id=WINDOW_PREFIX+"5110840", component="foundation", target="node115",
               label="serde_json SerializeStruct field for optional validator stakes (0x5110840)",
               start=VA, end=END, target_body_sha256=r["target_body_sha256"],
               source=dict(path=path, encoding="binary", offset=0, length=END-VA,
                           body_sha256=r["source_body_sha256"]),
               source_kind="published-crate rebuild", dependency="vendored-crates",
               dependency_identity="vendored-crates:serde_json",
               boundary_basis="Complete #115 .text FDE and STT_FUNC, epoch stakes field xrefs",
               evidence=report, relocations=dict(path=report, pointer=["records",0,"relocations"]))
    return dict(windows=[row], evidence_sha256={path:bodies_sha, report:census_sha})


if __name__ == "__main__":
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
