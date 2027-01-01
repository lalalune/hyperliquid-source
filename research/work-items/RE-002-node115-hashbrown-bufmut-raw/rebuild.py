"""Compare complete compiler outputs to node #115 without any placement or normalization."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR = "RE-001-node115-wave20-unattributed-a-census"
HARNESS = "thinlto_w2b"
INPUTS = {
    "Cargo.lock": "43169298e1e24882dc36e5a5bb11e35e3026334ada8122cd64d75defeba3b3d7",
    "Cargo.toml": "b4b68e2e594ee88e14e7775ddcabcc2fd83d64fa45f8d6e5d47570de6b944463",
    "src/main.rs": "0d08822f213a6c1e7043fc16a1088b0b0f5e9921ea8ef3966e1a004aea4c0728",
}
REJECTED = "b172bb6a5cc0a60cbdf82250669e4d5da4858ae22c7cfe9841db5c904f407393"
MEMBER = "thinlto_w2b-0ff057be855b225a.thinlto_w2b.77283dc3a18e1c8e-cgu.10.rcgu.o"
SECTIONS = {
    18: (MEMBER,
         "_ZN5bytes3buf7buf_mut6BufMut17has_remaining_mut17h33b6a0a73111e266E.llvm.2078468827834403620",
         "54593e3e4d32b8eab26a9705873376f7070c79b96c3946f8f6136f5a9074de45"),
    15: (MEMBER,
         "_ZN73_$LT$alloc..vec..Vec$LT$u8$GT$$u20$as$u20$bytes..buf..buf_mut..BufMut$GT$13remaining_mut17h7d41e3775f39a4daE.llvm.2078468827834403620",
         "2ac59f0b2f6932ee05315834d4ddc00d2590978bc4067a24589f6f65260df1e2"),
}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def compiler(build, n):
    objname, name, expected = SECTIONS[n]
    path, = sorted((build/HARNESS).glob("**/deps/"+objname))
    raw = path.read_bytes()
    elf = ELFFile(BytesIO(raw))
    table = elf.get_section_by_name(".symtab")
    t, = table.get_symbol_by_name(name)
    idx = t["st_shndx"]
    section = elf.get_section(idx)
    code = section.data()
    require(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL" and
            section["sh_flags"] & 4 and t["st_info"]["type"] == "STT_FUNC" and not t["st_value"] and
            len(code) == t["st_size"] == n and digest(code) == expected, "full compiler symbol")
    require(not any(s["sh_type"] in ("SHT_RELA", "SHT_REL") and s["sh_info"] == idx
                    for s in elf.iter_sections()), "unexpected relocation")
    aliases = [s.name for s in table.iter_symbols() if s["st_info"]["type"] == "STT_FUNC" and
               s["st_shndx"] == idx and s["st_size"] == n and not s["st_value"]]
    return code, dict(member=objname, symbol=name, sha256=digest(code), aliases=sorted(aliases))


def compiler_table(build):
    path, = sorted((build/HARNESS).glob("**/deps/"+MEMBER))
    elf = ELFFile(BytesIO(path.read_bytes()))
    symbols = elf.get_section_by_name(".symtab")
    hits = []
    for section in elf.iter_sections():
        if section["sh_type"] != "SHT_RELA" or not section.name.startswith(".rela.data.rel.ro."):
            continue
        rows = {}
        for r in section.iter_relocations():
            symbol = symbols.get_symbol(r["r_info_sym"])
            rows[r["r_offset"]] = dict(symbol=symbol.name, size=symbol["st_size"],
                                       kind=r["r_info_type"], addend=r["r_addend"])
        if all(rows.get(j, {}).get("symbol") == SECTIONS[n][1] for j, n in [(24, 15), (40, 18)]):
            hits.append((section, rows))
    (section, slots), = hits
    data = elf.get_section(section["sh_info"]).data()
    require(list(slots) == [0]+list(range(24, 376, 8)) and
            all(s["kind"] == 1 and s["addend"] == 0 and s["size"] > 0 for s in slots.values()),
            "compiler table relocations")
    require(len(data) == 376 and data == bytes(8)+struct.pack("<QQ", 24, 8)+bytes(352),
            "compiler receiver layout")
    return dict(section=section.name, slots=slots, size=24, alignment=8)


def compare(args):
    root = args.prior / PRIOR
    for filename, pin in INPUTS.items():
        require(digest((root/"harness"/HARNESS/filename).read_bytes()) == pin, "compiler inputs")
    raw = (root/"rejections.json").read_bytes()
    require(digest(raw) == REJECTED, "Wave 20 controls")
    rejected = {row[0]: row for row in json.loads(raw)["rows"]}
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "original ELF")
    _, intervals, _ = fde_extents(image)
    frames = {f["start"]: f for f in intervals if f["section"] == ".text"}
    elf = ELFFile(BytesIO(image))
    text = elf.get_section_by_name(".text")
    relro = elf.get_section_by_name(".data.rel.ro")
    def body(v):
        off = v - text["sh_addr"] + text["sh_offset"]
        return image[off:off+frames[v]["end"]-v]

    methods, raw_hits = {}, {}
    for n in SECTIONS:
        code, info = compiler(args.build, n)
        hits = sorted(v for v, f in frames.items() if f["end"] == v+n and body(v) == code)
        require(len(hits) == 14, "full FDE matches")
        methods[n] = code, dict(info, matches=hits)
        raw_hits.update({q: n for q in hits})
    compiled = compiler_table(args.build)
    offsets = compiled["slots"]
    slots = {slot: q for slot, info, q in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if info == 8 and relro["sh_addr"] <= slot < relro["sh_addr"]+relro["sh_size"]}
    tables = {}
    refs = {}
    for slot, q in slots.items():
        if raw_hits.get(q) != 15:
            continue
        base = slot-24
        require(base % 8 == 0 and relro["sh_addr"] <= base and
                base+376 <= relro["sh_addr"]+relro["sh_size"], "dispatch extent")
        start = base - relro["sh_addr"] + relro["sh_offset"]
        require(struct.unpack_from("<QQ", image, start+8) == (compiled["size"], compiled["alignment"]),
                "matching receiver layout")
        native = {o: slots[base+o] for o in offsets}
        require(all(frames[v]["end"] == v+offsets[o]["size"] for o, v in native.items()),
                "all 45 compiler extents")
        discrepancies = [[i, j] for i in offsets for j in offsets if i < j and
                         (offsets[i]["symbol"] == offsets[j]["symbol"]) != (native[i] == native[j])]
        require(discrepancies in ([], [[288,296], [288,320], [296,312], [312,320]]),
                "preserved sibling alias differences")
        require(raw_hits[native[40]] == 18 and native[24] == q and
                {native[24], native[40]}.isdisjoint({native[o] for o in offsets if o not in (24, 40)}),
                "paired distinct methods")
        tables[base] = dict(slots=native, alias_discrepancies=discrepancies)
        for o in (24, 40):
            require(native[o] not in refs, "unique receiver table")
            refs[native[o]] = dict(base=base, offset=o)
    require(len(tables) == 14 and set(refs) == set(raw_hits) and
            sum(bool(row["alias_discrepancies"]) for row in tables.values()) == 2,
            "complete pairs and controls")
    records, blob = [], bytearray()
    for v, n in sorted(raw_hits.items()):
        code, info = methods[n]
        native = body(v)
        require(code == native and digest(native) == info["sha256"], "unmasked comparison")
        f = frames[v]
        r = dict(start=v, end=v+n, bytes=n, fde=f["fde"], lsda=f["lsda"],
                 source_body_sha256=info["sha256"], target_body_sha256=digest(native),
                 raw_equal_bytes=n, relocation_bytes=0, controls=n*8+2)
        for index in range(8*n):
            bad = bytearray(code)
            bad[index//8] ^= 1 << (index%8)
            require(bad != native and digest(bad) != digest(native), "bit edit")
        require(code[:-1] != native and code+b"\x00" != native, "extent controls")
        if v in rejected:
            row = rejected[v]
            require(row[1] == v+n and row[2] == "no_tier" and row[3] == len(info["matches"]),
                    "preserved earlier rejection")
            r.update(previous_rejection=row)
        r.update(dispatch=refs[v], dependency="vendored-crates",
                 id=f"node115-bufmut-raw-{v:x}", source_offset=len(blob))
        records.append(r)
        blob.extend(code)
    require(sum("previous_rejection" in r for r in records) == 22 and
            len(records) == 28 and len(blob) == 462, "selected extents")
    report = dict(target_sha256=TARGET, inputs=INPUTS, previous_rejections_sha256=REJECTED,
                  harness=HARNESS, methods={n: t for n, (code, t) in methods.items()}, records=records,
                  compiler_dispatch=compiled, tables=tables, bodies_sha256=digest(blob))
    return {"bodies.bin": bytes(blob), "records.json": (json.dumps(report, sort_keys=True, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift "+name)
        print(digest(data), name)
    print(TARGET, "28 complete FDEs, 462 raw bytes, 14 dispatch pairs, zero relocations")
