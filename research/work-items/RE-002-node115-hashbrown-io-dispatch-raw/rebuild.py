"""Compare complete compiler outputs to node #115 without any placement or normalization."""
import argparse
from collections import defaultdict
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
    "log4rs": {
        "03": "de4d5aaf9753dbf8d7686b9aa0f58b101c44eee96d7f1c7e1e77c82389edb4e4",
        "13": "abadb32a004872fb3e67c92bb8236199d718ad3559875d001fab5f41b4e7fdf3",
        "14": "60548406971a0b77289dd507348851b414f4d575ed8744c2516d21a12cb3ae91",
    },
    "std": {"0": "966f7c1cb09bc00784065ccd60ed7e1e1a914e39513ac4d6d1b5aa2a5126b841"},
}
# Receiver fragment at offset 24, descriptor length, selected slots.
FAMILIES = {
    "SizeTrigger": ("size..SizeTrigger", 48, {40: "is_pre_process"}),
    "ConsoleAppender": ("console..ConsoleAppender", 48, {40: "flush"}),
    "RollingFileAppender": ("rolling_file..RollingFileAppender", 48, {40: "flush"}),
    "MaxWidthWriter": ("pattern..MaxWidthWriter", 88, {40: "is_write_vectored"}),
    "LeftAlignWriter": ("pattern..LeftAlignWriter", 88, {40: "is_write_vectored"}),
    "RightAlignWriter": ("pattern..RightAlignWriter", 88, {40: "is_write_vectored", 48: "flush"}),
    "WriterLock": ("console..WriterLock", 88, {40: "is_write_vectored"}),
    "LogWriter": ("rolling_file..LogWriter", 88, {40: "is_write_vectored", 80: "set_style"}),
    "Stderr": ("6Stderr", 80, {40: "is_write_vectored", 48: "flush"}),
    "Vec<u8>": ("3VechE", 80, {40: "is_write_vectored", 48: "flush"}),
}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def read(path, pin):
    raw = path.read_bytes()
    require(digest(raw) == pin, "compiler object")
    elf = ELFFile(BytesIO(raw))
    require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "object format")
    syms = elf.get_section_by_name(".symtab")
    rels = {s["sh_info"]: s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA"}
    require(all(s["sh_type"] != "SHT_REL" for s in elf.iter_sections()), "explicit addends")
    for index, refs in rels.items():
        table = elf.get_section(index)
        if not table.name.startswith(".data.rel.ro.") or table.data_size not in (48, 80, 88):
            continue
        sites = list(refs.iter_relocations())
        names = {}
        for r in sites:
            sym = syms.get_symbol(r["r_info_sym"])
            names[r["r_offset"]] = sym.name or elf.get_section(sym["st_shndx"]).name.removeprefix(".text.")
        matches = [family for family, (fragment, n, _) in FAMILIES.items()
                   if fragment in names.get(24, "") and n == table.data_size]
        if not matches:
            continue
        family, = matches
        require(set(names) - {0} == set(range(24, table.data_size, 8)) and len(sites) == len(names)
                and all(r["r_info_type"] == 1 and not r["r_addend"] for r in sites), "full vtable")
        size, align = struct.unpack_from("<QQ", table.data(), 8)
        require(table.data() == struct.pack("<QQQ", 0, size, align)+bytes(table.data_size-24), "layout")
        symbols, codes = {}, {}
        for k, name in names.items():
            sym, = syms.get_symbol_by_name(name)
            idx = sym["st_shndx"]
            if idx == "SHN_UNDEF":
                symbols[k] = dict(symbol=name, bytes=None)
                continue
            section = elf.get_section(idx)
            code = section.data()
            require(sym["st_info"]["type"] == "STT_FUNC" and not sym["st_value"] and
                    sym["st_size"] == len(code) and section["sh_flags"] & 4, "whole section")
            relocations = []
            if idx in rels:
                for r in rels[idx].iter_relocations():
                    relocations.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                                            addend=r["r_addend"]))
            codes[k] = code
            symbols[k] = dict(symbol=name, bytes=len(code), sha256=digest(code), relocations=relocations)
        for k, method in FAMILIES[family][2].items():
            require(k in codes and not symbols[k]["relocations"] and method in names[k], "raw method")
        yield codes, dict(family=family, member=path.name, name=table.name, layout=[size, align],
                          symbols=symbols, slots=FAMILIES[family][2])


def analyze(args):
    prior = args.prior / PRIOR
    root = prior / "harness" / HARNESS
    require(all(digest((root / f).read_bytes()) == pin for f, pin in INPUTS.items()), "inputs")
    negative = (prior / "rejections.json").read_bytes()
    require(digest(negative) == REJECTED, "prior controls")
    rejections = {r[0]: r for r in json.loads(negative)["rows"]}
    tables = []
    for crate, parts in OBJECTS.items():
        for cgu, pin in parts.items():
            pattern = HARNESS+"-*."+crate+"-*."+crate+".*-cgu."+cgu+".rcgu.o.rcgu.o"
            path, = sorted((args.target / "x86_64-unknown-linux-gnu/release/deps").glob(pattern))
            tables.extend(read(path, pin))
    require(len(tables) == 12, "compiler table count")
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "original ELF")
    frames = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}
    elf = ELFFile(BytesIO(image))
    text = elf.get_section_by_name(".text")
    bias = text["sh_offset"] - text["sh_addr"]
    ro = elf.get_section_by_name(".data.rel.ro")
    delta = ro["sh_offset"] - ro["sh_addr"]
    slots = {q: v for q, kind, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if kind == 8 and ro["sh_addr"] <= q < ro["sh_addr"]+ro["sh_size"]}
    positions = defaultdict(list)
    for q, v in slots.items():
        positions[v].append(q)

    def native(v):
        return image[bias+v:bias+frames[v]["end"]]

    aliases = {}
    codeset = {code for codes, d in tables for k, code in codes.items() if k in d["slots"]}
    for code in sorted(codeset):
        aliases[code.hex()] = sorted(v for v, f in frames.items()
                                     if f["end"] == v+len(code) and native(v) == code)
    selected = defaultdict(list)
    bases = set()
    for i, (codes, d) in enumerate(tables):
        first = min(d["slots"])
        candidates = [p-first for va in aliases[codes[first].hex()] for p in positions[va]]
        failures, admitted = [], []
        for b in sorted(candidates):
            if list(struct.unpack_from("<QQ", image, delta+b+8)) != d["layout"]:
                continue
            src = d["symbols"]
            if (b in slots) != (0 in src) or not all(slots.get(b+k) in frames for k in src):
                failures.append(dict(base=b, role="missing pointer or FDE"))
                continue
            evidence = {}
            for k, origin in src.items():
                v = slots[b+k]
                body = native(v)
                score = compare(codes[k], body, origin["relocations"]) if len(body) == origin["bytes"] else None
                evidence[k] = dict(start=v, bytes=len(body), sha256=digest(body), comparison=score)
            if not all(evidence[k]["comparison"] and evidence[k]["comparison"]["relocation_qualified"]
                       for k in (24, 32)) or not all(codes[k] == native(slots[b+k]) for k in d["slots"]):
                failures.append(dict(base=b, role="neighbor mismatch", evidence=evidence))
                continue
            admitted.append(dict(base=b, evidence=evidence))
            bases.add(b)
            for k in d["slots"]:
                selected[slots[b+k]].append(dict(table=i, slot=k, base=b))
        d.update(candidates=len(candidates), admitted=admitted, failed_same_layout=failures)
        require(len(admitted) == 1, "unique descriptor")
        print(d["family"], d["layout"], len(admitted), [hex(a["base"]) for a in admitted])
    records, blob = [], bytearray()
    for v, refs in sorted(selected.items()):
        table, k = refs[0]["table"], refs[0]["slot"]
        codes, origin = tables[table]
        code = codes[k]
        method = origin["slots"][k]
        families = sorted({tables[ref["table"]][1]["family"] for ref in refs})
        for ref in refs:
            other, item = tables[ref["table"]]
            require(other[ref["slot"]] == code and item["slots"][ref["slot"]] == method, "shared role")
        dep = "rust-std" if method == "is_write_vectored" or families[0] in ("Stderr", "Vec<u8>") else "vendored-crates"
        body, frame = native(v), frames[v]
        require(code == body and digest(code) == digest(body) == origin["symbols"][k]["sha256"], "raw comparison")
        for bit in range(8*len(code)):
            bad = bytearray(code)
            bad[bit//8] ^= 1 << (bit%8)
            require(bad != body and digest(bad) != digest(body), "bit corruption")
        require(code[:-1] != body and code+b"\0" != body, "extent controls")
        r = dict(id=f"node115-io-dispatch-raw-{v:x}", start=v, end=frame["end"], fde=frame["fde"],
                 lsda=frame["lsda"], source_offset=len(blob), bytes=len(code), raw_equal_bytes=len(code),
                 relocation_bytes=0, source_body_sha256=digest(code), target_body_sha256=digest(body),
                 dependency=dep, families=families, method=method, tables=refs)
        if v in rejections:
            r.update(previous_rejection=rejections[v])
        records.append(r)
        blob.extend(code)
        print(hex(v), method, families)
    require(len(records) == len(bases) == 12 and len(blob) == 32, "scope")
    require(sum("previous_rejection" in r for r in records) == 3, "Wave 20 controls")
    require(sum(len(v) for v in aliases.values()) == 336, "raw aliases")
    require(sum(len(t["failed_same_layout"]) for _, t in tables) == 7, "same-layout rejects")
    print("12 FDEs, 32/32 raw, 12 descriptors, 7 same-layout controls, 324 other aliases")
    print("256 bit and 24 extent corruptions rejected")
    report = dict(target_sha256=TARGET, bodies_sha256=digest(blob), records=records, compiler_objects=OBJECTS,
                  aliases=aliases, prior_rejections_sha256=REJECTED, tables=[t[1] for t in tables])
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
