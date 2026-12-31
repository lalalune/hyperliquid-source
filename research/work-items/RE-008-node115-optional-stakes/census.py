"""RE-008 #3926. Check the consensus stakes option through its JSON field boundary."""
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
WINDOW_PREFIX = "node115-re008-optional-stakes-"
VA, END = 0x4d52510, 0x4d52680
KEYS = {0x917330: b"validator_to_stake", 0x917342: b"hard_validators"}
SLOTS = {0x64e6440: 0x5c558a0, 0x64e6448: 0x5c55a00, 0x64df4c0: 0x1680cab}
FIELDS = {
    0x37: (0x64e6440, "serialize_map"), 0xa4: (0x917330, ".rodata"),
    0xb4: (0x51120f0, "serialize_field"), 0xc4: (0x917342, ".rodata"),
    0xd4: (0x510f740, "serialize_field"), 0xec: (0x4df8560, "drop_in_place"),
    0x151: (0x64e6448, "SerializeStruct$GT$3end"), 0x15e: (0x4df8560, "drop_in_place"),
    0x166: (0x63f0a50, "_Unwind_Resume"), 0x16c: (0x64df4c0, "panic_in_cleanup"),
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
    o, sym = funcs["stakes"]
    sec = o.get_section(sym["st_shndx"])
    b = sec.data()
    check(sec.name == ".text.stakes" and not sym["st_value"] and sym["st_size"] == len(b), "STT_FUNC")
    if control:
        return b

    def relocs(name):
        rel = o.get_section_by_name(".rela"+name)
        tab = o.get_section(rel["sh_link"])
        for r in rel.iter_relocations():
            symbol = tab.get_symbol(r["r_info_sym"])
            yield r, symbol.name or o.get_section(symbol["st_shndx"]).name

    rows, helpers = [], {}
    for r, n in relocs(sec.name):
        i = r["r_offset"]
        dest, stem = FIELDS[i]
        kind = 2 if dest in KEYS else 9 if dest in SLOTS else 4
        check(stem in n and r["r_info_type"] == kind and r["r_addend"] == -4 and not u32(b, i), n)
        if kind == 2:
            check(o.get_section_by_name(n).data() == KEYS[dest], n)
        if kind == 4 and dest != 0x63f0a50:
            helper = n.removeprefix(".text.")
            h, s = funcs[helper]
            body = h.get_section(s["st_shndx"]).data()
            check(not s["st_value"] and s["st_size"] == len(body), "helper extent")
            item = (helper, len(body), sha(body))
            check(helpers.setdefault(dest, item) == item, "two different drops")
        rows.append(dict(offset=i, width=4, type=kind, addend=-4, symbol=n, endpoint=hex(dest)))
    check([r["offset"] for r in rows] == list(FIELDS) and len(helpers) == 3, "RELA")
    frame = o.get_section_by_name(".eh_frame").data()
    links = {n: r["r_offset"] for r, n in relocs(".eh_frame") if r["r_info_type"] == 2 and not r["r_addend"]}
    pc = links[sec.name]
    lsda = ".gcc_except_table.stakes"
    cie = pc-4-u32(frame, pc-4)
    check(links[lsda] == pc+9 and links["DW.ref.rust_eh_personality"] == cie+19, "frame links")
    return (b, rows, helpers, frame[cie:cie+4+u32(frame, cie)],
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
          and idx[0x595f490]["end"] == 0x595f649 and idx[0x5110840]["end"] == 0x5110a84, "FDE")
    for pc, opcode, dest in [(0x595f52b, "488d35", 0x9383ef), (0x595f53a, "e8", 0x5110840),
                             (0x51108fd, "e8", VA), (0x5112269, "e8", 0x4ffdd80),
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
    body, rows, helpers, cie, frame, lsda = first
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
    for a, (name, size, digest) in helpers.items():
        n = idx[a]["end"]-a
        print("helper", hex(a), name, size, digest, n, sha(read(a, n)))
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
    short = extract(folder/"short", True)
    diff = [i for i, (x, y) in enumerate(zip(short, body)) if x != y]
    check(len(short) == len(body) and diff == [0x31] and short[0x31] == 1, diff)
    print("capacity one", sha(short), diff)
    rec = dict(start=VA, end=END, fde=fde, symbol="stakes", source_offset=0, source_body_sha256=sha(body),
               target_body_sha256=sha(target), relocations=rows, comparison=stats)
    doc = dict(target_sha256=SHA, records=[rec])
    for name, raw in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if write:
            (HERE/name).write_bytes(raw)
        check((HERE/name).read_bytes() == raw, name)
    print("PASS stakes builder, 368 mutations")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base+"/bodies.bin", base+"/census.json"
    r, = records
    check((r["start"], r["end"]) == (VA, END), "builder")
    row = dict(id=WINDOW_PREFIX+"4d52510", component="consensus", target="node115",
               label="Optional validator stakes JSON value (0x4d52510)",
               start=VA, end=END, target_body_sha256=r["target_body_sha256"],
               source=dict(path=path, encoding="binary", offset=0, length=END-VA,
                           body_sha256=r["source_body_sha256"]),
               source_kind="Rust 1.95.0 ThinLTO optional stakes serializer",
               boundary_basis="Complete #115 .text FDE and STT_FUNC, epoch stakes field xrefs",
               evidence=report, relocations=dict(path=report, pointer=["records",0,"relocations"]))
    return dict(windows=[row], evidence_sha256={path:bodies_sha, report:census_sha})


if __name__ == "__main__":
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
