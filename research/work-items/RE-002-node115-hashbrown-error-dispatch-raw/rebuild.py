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
HARNESS = "thinlto_sv1"
INPUTS = {
    "Cargo.toml": "da9414d3e40ed6533d009486d6507a9300a5ee1e5b4fea8776a9b83788eb7e27",
    "Cargo.lock": "96e816e7114a7b693aa570896fdd72edcf5f09924e0a4b8b16064d1b8ceb6557",
    "src/main.rs": "9c1811750902c333b62b493b59becc341d6d0aea678235867b2c24d684735557"
}
REJECTED = "b172bb6a5cc0a60cbdf82250669e4d5da4858ae22c7cfe9841db5c904f407393"
SECTIONS = {
    (17, 72): ("thinlto_sv1-eefa8ce319e0a58e.thinlto_sv1.cf3fd98d9b3cfffe-cgu.11.rcgu.o",
        "_ZN4core5error5Error5cause17hb56e98a42cab54bdE.llvm.14371340882031013583",
        "838c5799f859d60a76d170688747fd54956fa45e7d469a69440e66b95f76e12d"),
    (17, 48): ("thinlto_sv1-eefa8ce319e0a58e.thinlto_sv1.cf3fd98d9b3cfffe-cgu.11.rcgu.o",
        "_ZN58_$LT$hyper..error..Error$u20$as$u20$core..error..Error$GT$6source17hc273ebe436a8f308E.llvm.14371340882031013583",
        "838c5799f859d60a76d170688747fd54956fa45e7d469a69440e66b95f76e12d"),
    (14, 72): ("thinlto_sv1-eefa8ce319e0a58e.thinlto_sv1.cf3fd98d9b3cfffe-cgu.06.rcgu.o",
        "_ZN4core5error5Error5cause17h0f9788de2738d654E",
        "6600205fa9d2c1985f21b0b0246ce92d3994951ea1306c16610c531629f7988c"),
    (14, 48): ("thinlto_sv1-eefa8ce319e0a58e.thinlto_sv1.cf3fd98d9b3cfffe-cgu.06.rcgu.o",
        "_ZN72_$LT$anyhow..error..ErrorImpl$LT$E$GT$$u20$as$u20$core..error..Error$GT$6source17h28eb4f7762006d53E",
        "6600205fa9d2c1985f21b0b0246ce92d3994951ea1306c16610c531629f7988c"),
    (23, 32): ("thinlto_sv1-eefa8ce319e0a58e.thinlto_sv1.cf3fd98d9b3cfffe-cgu.06.rcgu.o",
        "_ZN72_$LT$anyhow..error..ErrorImpl$LT$E$GT$$u20$as$u20$core..fmt..Display$GT$3fmt17h5579c3eda1b43ba2E",
        "8cec43794452b3a01116766e1722fd62d0105b83e7e146b435205fe5337908f8"),
}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def compiler(build, n, slot):
    objname, name, expected = SECTIONS[n, slot]
    path, = (build/HARNESS).glob("**/deps/"+objname)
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


def compiler_tables(build, n):
    member = SECTIONS[n, 48][0]
    path, = (build/HARNESS).glob("**/deps/"+member)
    elf = ELFFile(BytesIO(path.read_bytes()))
    symbols = elf.get_section_by_name(".symtab")
    hits = []
    for section in elf.iter_sections():
        if section["sh_type"] != "SHT_RELA" or not section.name.startswith(".rela.data.rel.ro."):
            continue
        raw = elf.get_section(section["sh_info"]).data()
        if len(raw) != 88:
            continue
        rows = {}
        for r in section.iter_relocations():
            symbol = symbols.get_symbol(r["r_info_sym"])
            name = symbol.name or elf.get_section(symbol["st_shndx"]).name.removeprefix(".text.")
            rows[r["r_offset"]] = dict(symbol=name, kind=r["r_info_type"], addend=r["r_addend"])
        if not all(rows.get(j, {}).get("symbol") == SECTIONS[n, j][1] for j in (48, 72)):
            continue
        require(list(rows) == [0]+list(range(24, 88, 8)) and
                all(s["kind"] == 1 and s["addend"] == 0 for s in rows.values()),
                "compiler table relocations")
        if n == 14:
            require(rows[32]["symbol"] == SECTIONS[23, 32][1], "Display slot")
        size, alignment = struct.unpack_from("<QQ", raw, 8)
        require(alignment == 8 and raw[:8] == bytes(8) and raw[24:] == bytes(64), "receiver")
        hits.append(dict(section=section.name, slots=rows, size=size, alignment=alignment))
    require(sorted(row["size"] for row in hits) == ([56, 72, 80] if n == 14 else [8]),
            "object tables")
    return hits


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
    compiled = {}
    for (n, slot) in SECTIONS:
        code, info = compiler(args.build, n, slot)
        if n in methods:
            require(methods[n][0] == code and slot not in methods[n][1]["symbols"], "two distinct roles")
            methods[n][1]["symbols"][slot] = info
            continue
        hits = sorted(v for v, f in frames.items() if f["end"] == v+n and body(v) == code)
        require(len(hits) == {14: 16, 17: 8, 23: 8}[n], "full raw comparisons")
        methods[n] = code, dict(symbols={slot: info}, matches=hits, sha256=digest(code))
        raw_hits.update({q: n for q in hits})
        if n != 23:
            compiled[n] = compiler_tables(args.build, n)
    slots = {slot: q for slot, info, q in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if info == 8 and relro["sh_addr"] <= slot < relro["sh_addr"]+relro["sh_size"]}
    observed = {addr for addr, v in slots.items() if v in raw_hits}
    tables, refs, covered = {}, {}, set()
    def receiver(t):
        require(t % 8 == 0 and relro["sh_addr"] <= t <= relro["sh_addr"]+relro["sh_size"]-32,
                "dispatch address")
        offset = t - relro["sh_addr"] + relro["sh_offset"]
        return struct.unpack_from("<QQ", image, offset+8)
    for slot in sorted(observed):
        n = raw_hits[slots[slot]]
        if n == 23 or raw_hits.get(slots.get(slot+24)) != n:
            continue
        base = slot-48
        offsets = compiled[n][0]["slots"]
        native = {o: slots[base+o] for o in offsets}
        size, align = receiver(base)
        display = native[40]
        require(receiver(display) == (size, align) and align == 8 and
                slots[display] == native[0] and slots[display+24] == native[32], "Display supertrait")
        heights = {o: frames[v]["end"] - v for o, v in native.items() if o != 40}
        require([heights[o] for o in (56,64,80)] == [14,13,1], "Error siblings")
        targets = [48, 72]
        if n == 14:
            require(size in (56,64,72,80) and heights[24] == 6 and raw_hits.get(native[32]) == 23,
                    "anyhow layout")
            targets.append(32)
            covered.add(display+24)
        else:
            require(size == 8 and heights[32] == 138 and (heights[0], heights[24]) in [(179,507), (208,495)],
                    "Hyper-like layout")
        tables[base] = dict(size=size, alignment=align, slots=native, lengths=heights,
                            represented_size=size in [row["size"] for row in compiled[n]])
        for o in targets:
            v = native[o]
            require((raw_hits[v], o) in SECTIONS and v not in (native[0],native[24]), "distinct roles")
            ref = refs.setdefault(v, dict(offset=o, bases=[]))
            require(ref["offset"] == o, "stable role")
            ref["bases"].append(base)
            covered.add(base+o)
    require(set(refs) == set(raw_hits) and observed == covered and len(tables) == 52 and
            sum(not t["represented_size"] for t in tables.values()) == 21, "all references")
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
        slot = refs[v]["offset"]
        r.update(dispatch=refs[v], dependency="rust-core" if slot == 72 else "vendored-crates",
                 id=f"node115-error-dispatch-raw-{v:x}", source_offset=len(blob))
        records.append(r)
        blob.extend(code)
    require(sum("previous_rejection" in r for r in records) == 20 and
            len(records) == 32 and len(blob) == 544, "selected extents")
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
    print(TARGET, "32 complete FDEs, 544 raw bytes, 52 Error tables, zero relocations")
