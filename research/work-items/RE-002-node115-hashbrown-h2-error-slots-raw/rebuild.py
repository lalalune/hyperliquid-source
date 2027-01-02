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
from byte_progress import compare

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR = "RE-001-node115-wave20-unattributed-a-census"
HARNESS = "thinlto_sv1"
INPUTS = {
    "Cargo.toml": "da9414d3e40ed6533d009486d6507a9300a5ee1e5b4fea8776a9b83788eb7e27",
    "Cargo.lock": "96e816e7114a7b693aa570896fdd72edcf5f09924e0a4b8b16064d1b8ceb6557",
    "src/main.rs": "9c1811750902c333b62b493b59becc341d6d0aea678235867b2c24d684735557"
}
REJECTED = "b172bb6a5cc0a60cbdf82250669e4d5da4858ae22c7cfe9841db5c904f407393"
OBJECTS = {
    "hyper": ("11", "fb72ab657b88903a5f06103584c6a38c1adebf1093ec5caa23db1da6717764ec"),
    "h2": ("15", "5c2a02667509c57bfc058320603a0ab876bbb6c6456d7f7fa833a74f2ff56e3e"),
}
ROLES = {48: "source", 72: "cause", 80: "provide"}
EXCLUDE = {0x2e856a0, 0x2e8a1a0, 0x2e856d0}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def compiler(path, pin):
    raw = path.read_bytes()
    require(digest(raw) == pin, "compiler object")
    elf = ELFFile(BytesIO(raw))
    require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "compiler ELF")
    rel = {s["sh_info"]: s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA"}
    require(all(s["sh_type"] != "SHT_REL" for s in elf.iter_sections()), "explicit addends")
    return elf, elf.get_section_by_name(".symtab"), rel


def read(target):
    objects, members = {}, {}
    for crate, (cgu, pin) in OBJECTS.items():
        path, = sorted((target / "x86_64-unknown-linux-gnu/release/deps").glob(
            HARNESS+"-*."+crate+"-*."+crate+".*-cgu."+cgu+".rcgu.o.rcgu.o"))
        members[crate] = path.name
        objects[crate] = compiler(path, pin)
    elf, syms, rel = objects["hyper"]

    def name(s):
        return s.name or elf.get_section(s["st_shndx"]).name.removeprefix(".text.")

    def slots(index):
        rows = list(rel[index].iter_relocations())
        require(all(r["r_info_type"] == 1 and not r["r_addend"] for r in rows), "table entries")
        return {r["r_offset"]: syms.get_symbol(r["r_info_sym"]) for r in rows}

    tables = []
    for i in rel:
        sec = elf.get_section(i)
        if not sec.name.startswith(".data.rel.ro.") or sec.data_size != 88:
            continue
        refs = slots(i)
        if 24 in refs and "h2..error..Error" in name(refs[24]):
            tables.append((sec, refs))
    (sec, refs), = tables
    require(set(refs) == {0, *range(24, 88, 8)} and
            struct.unpack_from("<QQ", sec.data(), 8) == (40, 8), "compiler Error layout")
    index = refs[40]["st_shndx"]
    aux = elf.get_section(index)
    pairs = slots(index)
    require(aux.data_size == 32 and struct.unpack_from("<QQ", aux.data(), 8) == (40, 8)
            and name(pairs[0]) == name(refs[0]) and name(pairs[24]) == name(refs[32]), "Display layout")
    symbols, codes, literals = {}, {}, {}
    for k in sorted(set(refs)-{40}):
        symbol = name(refs[k])
        crate = "h2" if k == 32 else "hyper"
        obj, table, relocations = objects[crate]
        fn, = table.get_symbol_by_name(symbol)
        idx = fn["st_shndx"]
        section = obj.get_section(idx)
        code = section.data()
        require(fn["st_info"]["type"] == "STT_FUNC" and not fn["st_value"] and
                fn["st_size"] == len(code) and section["sh_flags"] & 4, "whole compiler section")
        fields = []
        if idx in relocations:
            for r in relocations[idx].iter_relocations():
                off = r["r_offset"]
                fields.append(dict(offset=off, width=4, kind=r["r_info_type"], addend=r["r_addend"]))
                if r["r_info_type"] != 2 or r["r_addend"] != -4:
                    continue
                ref = table.get_symbol(r["r_info_sym"])
                if not isinstance(ref["st_shndx"], int):
                    continue
                data = obj.get_section(ref["st_shndx"]).data()[ref["st_value"]:]
                if k in (56, 64):
                    value = data[:16 if k == 56 else 40]
                elif k == 24 and off in (23, 52):
                    value = data[:5 if off == 23 else 4]
                elif k == 32 and code[off-3:off] == b"\x48\x8d\x15":
                    value = data[:data.index(b"\0")+1]
                else:
                    continue
                literals[(k, off)] = value
        if k in ROLES:
            require(not fields and "core5error5Error" in symbol, "raw core method")
        codes[k] = code
        symbols[k] = dict(symbol=symbol, crate=crate, bytes=len(code), sha256=digest(code), relocations=fields)
    return codes, literals, dict(members=members, table=sec.name, display=aux.name, symbols=symbols)


def analyze(args):
    prior = args.prior / PRIOR
    root = prior / "harness" / HARNESS
    require(all(digest((root / n).read_bytes()) == pin for n, pin in INPUTS.items()), "inputs")
    negative = (prior / "rejections.json").read_bytes()
    require(digest(negative) == REJECTED, "Wave 20 controls")
    rejected = {r[0]: r for r in json.loads(negative)["rows"]}
    codes, literals, source = read(args.target)
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "target")
    obj = ELFFile(BytesIO(image))
    ro = obj.get_section_by_name(".data.rel.ro")
    data = obj.get_section_by_name(".rodata")
    text = obj.get_section_by_name(".text")
    bias = text["sh_offset"] - text["sh_addr"]
    frames = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}
    slots = {q: v for q, kind, v in struct.iter_unpack("<QQq", obj.get_section_by_name(".rela.dyn").data())
             if kind == 8 and ro["sh_addr"] <= q < ro["sh_addr"]+ro["sh_size"]}

    def layout(p):
        return struct.unpack_from("<QQ", image, p+ro["sh_offset"]-ro["sh_addr"]+8)

    def native(v):
        return image[bias+v:bias+frames[v]["end"]]

    matched, excluded, chosen = [], [], {}
    for p, v in sorted(slots.items()):
        if v not in frames or frames[v]["end"] != v+len(codes[32]):
            continue
        base = p-32
        display = slots.get(base+40)
        if not display or slots.get(display+24) != v or slots.get(base) != slots.get(display):
            continue
        if layout(base) != (40, 8) or layout(display) != layout(base):
            continue
        if not all(slots.get(base+k) in frames for k in codes):
            excluded.append(dict(base=base, reason="missing method"))
            continue
        evidence = {}
        for k, code in codes.items():
            q = slots[base+k]
            body = native(q)
            rels = source["symbols"][k]["relocations"]
            score = compare(code, body, rels) if len(code) == len(body) else None
            evidence[k] = dict(start=q, bytes=len(body), sha256=digest(body), comparison=score)
        if not all(item["comparison"] and item["comparison"]["relocation_qualified"] for item in evidence.values()):
            excluded.append(dict(base=base, evidence=evidence))
            print("excluded", hex(base), [(k, s["bytes"], (s["comparison"] or {}).get("non_relocation_difference_offsets", [])[:5])
                                         for k, s in evidence.items() if not (s["comparison"] or {}).get("relocation_qualified")])
            continue
        refs = []
        for (k, off), code in literals.items():
            q = slots[base+k]
            a = q+off+4+struct.unpack_from("<i", native(q), off)[0]
            require(data["sh_addr"] <= a <= data["sh_addr"]+data["sh_size"]-len(code), "target literal")
            start = a-data["sh_addr"]+data["sh_offset"]
            value = image[start:start+len(code)]
            require((value == code) == (k != 56), "literal control "+str(k)+" "+str(off))
            refs.append(dict(slot=k, offset=off, address=a, source=code.hex(), target=value.hex()))
        matched.append(dict(base=base, display=display, methods=evidence, literals=refs))
        for k in ROLES:
            q = slots[base+k]
            require(native(q) == codes[k], "raw slot")
            chosen.setdefault(q, []).append(dict(base=base, slot=k, role=ROLES[k]))
    require(len(literals) == 13 and not excluded, "literal controls")
    print("tables", len(matched), "sites", len(chosen), "literals", len(literals))
    require(len(matched) == 5 and EXCLUDE <= chosen.keys() and len(chosen) == 14, "scope")
    records, blob = [], bytearray()
    for v, refs in sorted(chosen.items()):
        if v in EXCLUDE:
            continue
        code = codes[refs[0]["slot"]]
        for bit in range(8*len(code)):
            bad = bytearray(code)
            bad[bit//8] ^= 1 << (bit%8)
            require(bad != native(v) and digest(bad) != digest(native(v)), "bit mutation")
        require(code[:-1] != native(v) and code+b"\0" != native(v), "extent controls")
        frame = frames[v]
        row = dict(id=f"node115-h2-error-slots-raw-{v:x}", start=v, end=frame["end"],
                   fde=frame["fde"], lsda=frame["lsda"], bytes=len(code), source_offset=len(blob),
                   source_body_sha256=digest(code), target_body_sha256=digest(native(v)),
                   raw_equal_bytes=len(code), relocation_bytes=0, dependency="rust-core",
                   roles=sorted({r["role"] for r in refs}), references=refs)
        if v in rejected:
            row.update(previous_rejection=rejected[v])
        records.append(row)
        blob.extend(code)
    require(len(records) == 11 and len(blob) == 25 and all("previous_rejection" in r for r in records), "scope")
    print("FDEs", len(records), "raw bytes", len(blob), "prior controls", sum("previous_rejection" in r for r in records))
    report = dict(target_sha256=TARGET, bodies_sha256=digest(blob), records=records, compiler=source,
                  tables=matched, excluded=excluded, reserved=sorted(EXCLUDE), prior_rejections_sha256=REJECTED)
    return {"bodies.bin": bytes(blob), "records.json": (json.dumps(report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in analyze(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift "+name)
        print(digest(data), name)
