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
    "02": "4d702960afc83ce2af47c122a6fc157fe3b62b9321991d787b82b5bdc30f0880",
    "09": "59318b49300ac509c4653e222d4581012ae81d7346512416f4fb99682a897fe8",
    "11": "fb72ab657b88903a5f06103584c6a38c1adebf1093ec5caa23db1da6717764ec",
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


def read(target, unit):
    objects, members = {}, {}
    for cgu, pin in OBJECTS.items():
        path, = sorted((target / "x86_64-unknown-linux-gnu/release/deps").glob(
            HARNESS+"-*.hyper-*.hyper.*-cgu."+str(cgu)+".rcgu.o.rcgu.o"))
        members[cgu] = path.name
        objects[cgu] = compiler(path, pin)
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
        if "TimedOut" not in name(refs[24]):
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
            if isinstance(refs[k]["st_shndx"], int):
                cgu = unit
                fn, = syms.get_symbol_by_name(symbol)
            else:
                (cgu, fn), = [(u, s) for u, (_, table, _) in objects.items()
                              for s in table.get_symbol_by_name(symbol) or [] if isinstance(s["st_shndx"], int)]
            obj, table, relocations = objects[cgu]
            ix = fn["st_shndx"]
            section = obj.get_section(ix)
            code = section.data()
            require(fn["st_info"]["type"] == "STT_FUNC" and not fn["st_value"]
                    and fn["st_size"] == len(code) and section["sh_flags"] & 4, "whole method")
            fields, linked = [], None
            if ix in relocations:
                for r in relocations[ix].iter_relocations():
                    off = r["r_offset"]
                    fields.append(dict(offset=off, width=4, kind=r["r_info_type"], addend=r["r_addend"]))
                    if r["r_info_type"] != 2 or r["r_addend"] != -4:
                        continue
                    ref = table.get_symbol(r["r_info_sym"])
                    if not isinstance(ref["st_shndx"], int):
                        continue
                    referenced = obj.get_section(ref["st_shndx"])
                    data = referenced.data()[ref["st_value"]:]
                    if k in (48, 72):
                        require(not ref["st_value"] and off == 3 and referenced.data_size == 88, "timeout reference")
                        linked = referenced.name
                    if k in (56, 64):
                        constants[k] = (off, data[:16 if k == 56 else 40])
                    elif k in (24, 32) and code[off+4:off+5] == b"\xba" and k not in constants:
                        size, = struct.unpack_from("<I", code, off+5)
                        value = data[:size]
                        require(len(value) == size and 0 < size < 100, "label")
                        constants[k] = (off, value)
            require(k not in ROLES or (not fields and "core5error5Error" in symbol)
                    or (k in (48, 72) and linked and len(fields) == 1), "method fields")
            codes[k] = code
            symbols[k] = dict(symbol=symbol, linked=linked, cgu=cgu, bytes=len(code), sha256=digest(code), relocations=fields)
        tag = constants[24][1].decode("ascii")
        require(tag in symbols[24]["symbol"] and tag in symbols[32]["symbol"], "receiver label")
        yield codes, constants, dict(unit=unit, table=sec.name, display=aux.name, layout=layout, name=tag,
                                     members=members, symbols=symbols)


def analyze(args):
    prior = args.prior / PRIOR
    root = prior / "harness" / HARNESS
    require(all(digest((root / n).read_bytes()) == pin for n, pin in INPUTS.items()), "inputs")
    negative = (prior / "rejections.json").read_bytes()
    require(digest(negative) == REJECTED, "Wave 20 controls")
    rejected = {r[0]: r for r in json.loads(negative)["rows"]}
    compiler_tables = list(read(args.target, "02")) + list(read(args.target, "11"))
    require(len(compiler_tables) == 3, "compiler table count")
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
            links = {}
            for k in (48, 72):
                if source["symbols"][k]["linked"]:
                    q = slots[base+k]
                    require(native(q)[:3] == b"\x48\x8d\x15", "timeout table lea")
                    links[k] = q+7+struct.unpack_from("<i", native(q), 3)[0]
            accepted.append(dict(base=base, display=display, methods=evidence, literals=refs, links=links))
        print(source["unit"], source["name"], [hex(t["base"]) for t in accepted], "rejected", len(failed))
        results.append(dict(compiler=source, accepted=accepted, failed=failed))

    anchor, = [r for r in results if r["compiler"]["name"] == "KeepAliveTimedOut"]
    require(len(anchor["accepted"]) == 2, "timeout parent pair")
    used = set()
    for k in (48, 72):
        item = anchor["compiler"]["symbols"][k]
        child, = [r for r in results if r["compiler"]["unit"] == item["cgu"]
                  and r["compiler"]["table"] == item["linked"]]
        require(child["compiler"]["name"] == "TimedOut", "timeout child")
        pointers = {t["links"][k] for t in anchor["accepted"]}
        require(len(pointers) == 2 and pointers.isdisjoint(used) and len(child["accepted"]) == 4,
                "independent table routes")
        used.update(pointers)
        child["other_route"] = [t["base"] for t in child["accepted"] if t["base"] not in pointers]
        child["accepted"] = [t for t in child["accepted"] if t["base"] in pointers]
        require(len(child["accepted"]) == 2, "child correspondence")
    for (codes, _, source), row in zip(compiler_tables, results):
        for t in row["accepted"]:
            for k, role in ROLES.items():
                v = slots[t["base"]+k]
                ref = dict(base=t["base"], slot=k, role=role, family=source["name"])
                chosen.setdefault(v, []).append((codes[k], source["symbols"][k], ref))
    records, blob = [], bytearray()
    for v, candidates in sorted(chosen.items()):
        refs = [item[2] for item in candidates]
        code, symbol, _ = candidates[0]
        rels = symbol["relocations"]
        require(all(a == code and b["relocations"] == rels for a, b, _ in candidates), "alias bytes")
        score = compare(code, native(v), rels)
        require(score["relocation_qualified"] and score["raw_equal"] == (not rels), "slot score")
        if rels:
            require(rels == [dict(kind=2, offset=3, addend=-4, width=4)]
                    and code[3:7] == bytes(4) and not compare(code, native(v), [])["relocation_qualified"],
                    "unplaced PC32")
        for bit in range(8*len(code)):
            bad = bytearray(code)
            bad[bit//8] ^= 1 << (bit%8)
            masked = bool(rels) and 3 <= bit//8 < 7
            require(compare(bad, native(v), rels)["relocation_qualified"] == masked, "mask control")
        for wrong in (code[:-1], code+b"\0"):
            try:
                compare(wrong, native(v), rels)
            except ValueError:
                continue
            raise ValueError("wrong extent accepted")
        frame = frames[v]
        dep = "vendored-crates" if "KeepAliveTimedOut" in symbol["symbol"] else "rust-core"
        row = dict(id=f"node115-hyper-timeout-errors-{v:x}", start=v, end=frame["end"], fde=frame["fde"],
                   lsda=frame["lsda"], bytes=len(code), source_offset=len(blob), dependency=dep,
                   source_body_sha256=digest(code), target_body_sha256=digest(native(v)), comparison=score,
                   roles=sorted({r["role"] for r in refs}), references=refs, relocations=rels)
        if v in rejected:
            row.update(previous_rejection=rejected[v])
        records.append(row)
        blob.extend(code)
    require(len(records) == 13 and len(blob) == 71 and all("previous_rejection" in t for t in records),
            "scope and prior controls")
    for r in results:
        for t in r["accepted"]:
            fields = t["literals"]
            require(fields.keys() == {24, 32, 56, 64} and fields[56]["source"] != fields[56]["target"],
                    "TypeId diagnostic")
    print("FDEs", len(records), "bytes", len(blob), "raw", sum(t["comparison"]["raw_equal_bytes"] for t in records),
          "direct", sum(t["comparison"]["raw_equal"] for t in records),
          "prior controls", sum("previous_rejection" in r for r in records))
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
