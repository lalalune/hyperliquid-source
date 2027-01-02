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
    "sv1.01": ("thinlto_sv1.*-cgu.01.rcgu.o", "6769e1248fe0b3d857a29cbdc51eedd5c5834f7cf71b219d5f64b595a5ad7ef6"),
    "sv1.10": ("thinlto_sv1.*-cgu.10.rcgu.o", "1f1f5a572418958ab9c7d1759467fab4f4748a3978c244f1157231e690650f16"),
    "http_body": ("http_body-*.http_body.*-cgu.0.rcgu.o.rcgu.o", "be8e8539f49f371709fe521e7de5ec8085282cabbde808bed37e59fb5351d2d9"),
    "hyper_tls": ("hyper_tls-*.hyper_tls.*-cgu.0.rcgu.o.rcgu.o", "f83d0156cb6d02606b16238807ce1fdd132a259a023f179cf422987f4e4a3522"),
}
ROLES = {48: "source", 72: "cause", 80: "provide"}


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
    for cgu, (pattern, pin) in OBJECTS.items():
        path, = sorted((target / "x86_64-unknown-linux-gnu/release/deps").glob(
            HARNESS+"-*."+pattern))
        members[cgu] = path.name
        objects[cgu] = compiler(path, pin)
    for unit in ("sv1.01", "sv1.10"):
        yield from tables(unit, objects, members)


def tables(unit, objects, members):
    elf, syms, rel = objects[unit]

    def name(s):
        return s.name or elf.get_section(s["st_shndx"]).name.removeprefix(".text.")

    def slots(index):
        rows = list(rel[index].iter_relocations())
        require(all(r["r_info_type"] == 1 and not r["r_addend"] for r in rows), "compiler slots")
        return {r["r_offset"]: syms.get_symbol(r["r_info_sym"]) for r in rows}

    for i in rel:
        sec = elf.get_section(i)
        if not sec.name.startswith(".data.rel.ro.") or sec.data_size != 88:
            continue
        refs = slots(i)
        if 24 not in refs or not any(t in name(refs[24]) for t in ("ForceHttpsButUriNotHttps", "LengthLimitError")):
            continue
        require(set(refs) == set(range(24, 88, 8)), "Error slots")
        layout = struct.unpack_from("<QQ", sec.data(), 8)
        idx = refs[40]["st_shndx"]
        aux = elf.get_section(idx)
        pair = slots(idx)
        require(aux.data_size == 32 and struct.unpack_from("<QQ", aux.data(), 8) == layout
                and pair.keys() == {24} and name(pair[24]) == name(refs[32]), "Display slots")
        codes, symbols, constants = {}, {}, {}
        for k in sorted(set(refs)-{40}):
            symbol = name(refs[k])
            (cgu, fn), = [(u, s) for u, (_, table, _) in objects.items()
                          for s in table.get_symbol_by_name(symbol) or [] if isinstance(s["st_shndx"], int)]
            obj, table, relocations = objects[cgu]
            ix = fn["st_shndx"]
            section = obj.get_section(ix)
            code = section.data()
            require(fn["st_info"]["type"] == "STT_FUNC" and not fn["st_value"]
                    and fn["st_size"] == len(code) and section["sh_flags"] & 4, "whole method")
            fields = []
            if ix in relocations:
                for r in relocations[ix].iter_relocations():
                    off = r["r_offset"]
                    fields.append(dict(offset=off, width=4, kind=r["r_info_type"], addend=r["r_addend"]))
                    if r["r_info_type"] != 2 or r["r_addend"] != -4:
                        continue
                    ref = table.get_symbol(r["r_info_sym"])
                    if not isinstance(ref["st_shndx"], int):
                        continue
                    data = obj.get_section(ref["st_shndx"]).data()[ref["st_value"]:]
                    if k in (56, 64):
                        constants[k] = (off, data[:16 if k == 56 else 40])
                    elif k in (24, 32) and code[off+4:off+5] == b"\xba" and k not in constants:
                        size, = struct.unpack_from("<I", code, off+5)
                        value = data[:size]
                        require(len(value) == size and 0 < size < 100, "label")
                        constants[k] = (off, value)
            require(k not in ROLES or (not fields and "core5error5Error" in symbol), "raw method")
            codes[k] = code
            symbols[k] = dict(symbol=symbol, cgu=cgu, bytes=len(code), sha256=digest(code), relocations=fields)
        tag = constants[24][1].decode("ascii")
        require(tag in symbols[24]["symbol"] and tag in symbols[32]["symbol"], "receiver label")
        yield codes, constants, dict(table=sec.name, display=aux.name, layout=layout, name=tag,
                                     members=members, symbols=symbols)


def analyze(args):
    prior = args.prior / PRIOR
    root = prior / "harness" / HARNESS
    require(all(digest((root / n).read_bytes()) == pin for n, pin in INPUTS.items()), "inputs")
    negative = (prior / "rejections.json").read_bytes()
    require(digest(negative) == REJECTED, "Wave 20 controls")
    rejected = {r[0]: r for r in json.loads(negative)["rows"]}
    compiler_tables = list(read(args.target))
    require(len(compiler_tables) == 2, "compiler table count")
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

    results, chosen = [], {}
    for codes, constants, source in compiler_tables:
        accepted, failed = [], []
        for pos, v in sorted(slots.items()):
            if v not in frames or frames[v]["end"]-v != len(codes[24]):
                continue
            base = pos-24
            display = slots.get(base+40)
            if not display or base in slots or display in slots or slots.get(display+24) != slots.get(base+32):
                continue
            if layout(base) != source["layout"] or layout(display) != layout(base):
                continue
            if not all(slots.get(base+k) in frames for k in codes):
                continue
            evidence = {}
            for k, code in codes.items():
                q = slots[base+k]
                body = native(q)
                rels = source["symbols"][k]["relocations"]
                score = compare(code, body, rels) if len(code) == len(body) else None
                evidence[k] = dict(start=q, bytes=len(body), sha256=digest(body), comparison=score)
            differences = [k for k, w in evidence.items() if not (w["comparison"] or {}).get("relocation_qualified")]
            if differences:
                failed.append(dict(base=base, methods=differences))
                continue
            refs = {}
            for k, (off, code) in constants.items():
                q = slots[base+k]
                a = q+off+4+struct.unpack_from("<i", native(q), off)[0]
                require(data["sh_addr"] <= a <= data["sh_addr"]+data["sh_size"]-len(code), "target literal")
                start = a-data["sh_addr"]+data["sh_offset"]
                value = image[start:start+len(code)]
                refs[k] = dict(offset=off, address=a, source=code.hex(), target=value.hex())
            mismatch = [k for k, r in refs.items() if r["source"] != r["target"]]
            if any(k != 56 for k in mismatch):
                failed.append(dict(base=base, literals=mismatch))
                continue
            accepted.append(dict(base=base, display=display, methods=evidence, literals=refs))
            for k, role in ROLES.items():
                q = slots[base+k]
                require(native(q) == codes[k], "raw compiler entry")
                chosen.setdefault(q, []).append((codes[k], dict(base=base, slot=k, role=role, family=source["name"])))
        print(source["name"], [hex(t["base"]) for t in accepted], "rejected", len(failed), "constants", list(constants))
        results.append(dict(compiler=source, accepted=accepted, failed=failed))
    require([len(r["accepted"]) for r in results] == [1, 3], "table counts")
    require([len(r["failed"]) for r in results] == [24, 22], "candidate exclusions")
    for row in results:
        for table in row["accepted"]:
            items = table["literals"]
            require(items.keys() == {24, 32, 56, 64}, "witness set")
            require(items[56]["source"] != items[56]["target"], "TypeId diagnostic")
    records, blob = [], bytearray()
    for v, candidates in sorted(chosen.items()):
        if v in (0x29f5d90, 0x29f5de0):
            continue
        refs = [r for _, r in candidates]
        code = candidates[0][0]
        for bit in range(8*len(code)):
            bad = bytearray(code)
            bad[bit//8] ^= 1 << (bit%8)
            require(bad != native(v) and digest(bad) != digest(native(v)), "bit mutation")
        require(code[:-1] != native(v) and code+b"\0" != native(v), "extent controls")
        frame = frames[v]
        row = dict(id=f"node115-http-limits-policy-errors-raw-{v:x}", start=v, end=frame["end"],
                   fde=frame["fde"], lsda=frame["lsda"], bytes=len(code), source_offset=len(blob),
                   source_body_sha256=digest(code), target_body_sha256=digest(native(v)),
                   raw_equal_bytes=len(code), relocation_bytes=0, dependency="rust-core",
                   roles=sorted({r["role"] for r in refs}), references=refs)
        if v in rejected:
            row.update(previous_rejection=rejected[v])
        records.append(row)
        blob.extend(code)
    require(len(records) == 6 and len(blob) == 12, "full extents")
    require(all("previous_rejection" in r for r in records), "prior controls")
    print("FDEs", len(records), "raw bytes", len(blob), "prior controls", sum("previous_rejection" in r for r in records))
    report = dict(target_sha256=TARGET, bodies_sha256=digest(blob), records=records, tables=results,
                  prior_rejections_sha256=REJECTED)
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
