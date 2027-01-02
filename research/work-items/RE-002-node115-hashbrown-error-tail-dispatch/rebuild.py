"""Compare complete compiler outputs to node #115 with separate raw and relocation-qualified results."""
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
HARNESS = "RE-002-node115-thinlto-std-vendor-census/sv1/"
INPUTS = {
    HARNESS+"Cargo.toml": "da9414d3e40ed6533d009486d6507a9300a5ee1e5b4fea8776a9b83788eb7e27",
    HARNESS+"Cargo.lock": "96e816e7114a7b693aa570896fdd72edcf5f09924e0a4b8b16064d1b8ceb6557",
    HARNESS+"src/main.rs": "9c1811750902c333b62b493b59becc341d6d0aea678235867b2c24d684735557",
}
REJECTED = "b172bb6a5cc0a60cbdf82250669e4d5da4858ae22c7cfe9841db5c904f407393"
OBJECTS = {
    "log4rs": ("log4rs-*.08", "e94e93ffd8a71b3b23f9878444eb4e48735f535e798f2f855f75b6aa2f7d189c"),
    "anyhow": ("anyhow-*.1", "0f917d4b97f0abfa9aee66955fed32b74a3e11ed47f4ae1ac213aacb4f94253e"),
    "tls": ("native_tls-*.0", "3eb4e056ffe5c889cbd00402a1abd9d74215e7fc182adea260a447ec44c6971d"),
    "impl": ("native_tls-*.1", "2e3a59362a2eba673aa485ff4fe2ba48ff43ca6694ff45efd1eaa9f1fa020535"),
}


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


def build(target):
    base = target / "x86_64-unknown-linux-gnu/release/deps"
    units = {}
    for key, (pattern, pin) in OBJECTS.items():
        path, = sorted(base.glob(f"thinlto_sv1-*.{pattern}.rcgu.o.rcgu.o"))
        units[key] = (path.name, *compiler(path, pin))

    def extract(key, match):
        file, elf, syms, rel = units[key]
        defs = [s for s in syms.iter_symbols() if s["st_info"]["type"] == "STT_FUNC" and
                isinstance(s["st_shndx"], int) and match(s.name)]
        index, = {s["st_shndx"] for s in defs}
        sec = elf.get_section(index)
        code = sec.data()
        require(sec["sh_flags"] & 4 and all(not s["st_value"] and s["st_size"] == len(code)
                                          for s in defs), "whole compiler method")
        fields = []
        for r in rel[index].iter_relocations():
            symbol = syms.get_symbol(r["r_info_sym"])
            label = symbol.name or elf.get_section(symbol["st_shndx"]).name
            fields.append(dict(offset=r["r_offset"], width=4, symbol=label,
                               kind=r["r_info_type"], addend=r["r_addend"]))
        return code, dict(object=file, symbols=sorted(s.name for s in defs), relocations=fields,
                          sha256=digest(code), bytes=len(code))

    for name, slot, caller, callee, match in (
            ("anyhow ErrorImpl Debug", 24, "log4rs", "anyhow",
             lambda n: "anyhow..error..ErrorImpl" in n and "core..fmt..Debug" in n),
            ("native_tls Error Display", 32, "tls", "impl",
             lambda n: "native_tls..Error$u20$as$u20$core..fmt..Display" in n)):
        code, source = extract(caller, match)
        field, = source["relocations"]
        require(code == bytes.fromhex("ff2500000000") and field["kind"] == 9 and
                field["offset"] == 2 and field["addend"] == -4, "GOTPCREL tail")
        helper, meta = extract(callee, lambda n: n == field["symbol"])
        yield name, slot, code, source, helper, meta


def analyze(args):
    prior = args.prior / PRIOR
    root = PACKET.parent
    require(all(digest((root / n).read_bytes()) == pin for n, pin in INPUTS.items()), "inputs")
    negative = (prior / "rejections.json").read_bytes()
    require(digest(negative) == REJECTED, "Wave 20 controls")
    rejected = {r[0]: r for r in json.loads(negative)["rows"]}
    trials = list(build(args.target.resolve()))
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

    def dest(q, off, code=None):
        value = native(q) if code is None else code
        return q + off + 4 + struct.unpack_from("<i", value, off)[0]

    def literal(addr, n):
        require(data["sh_addr"] <= addr <= data["sh_addr"] + data.data_size - n, "rodata")
        pos = addr - data["sh_addr"] + data["sh_offset"]
        return image[pos:pos+n]

    pointers = {q: v for q, kind, v in struct.iter_unpack("<QQq", obj.get_section_by_name(".rela.dyn").data())
                if kind == 8}
    records, blob, families = [], bytearray(), []
    for name, offset, code, source, helper, meta in trials:
        # Resolve the helper first. No target operand is an input to either compiler body.
        helper_matches = []
        rejected_helpers = []
        for q in frames:
            if frames[q]["end"] - q != len(helper):
                continue
            score = compare(helper, native(q), meta["relocations"])
            if score["relocation_qualified"]:
                helper_matches.append((q, score))
            else:
                rejected_helpers.append(q)
        (callee, helper_score), = helper_matches
        got, = [a for a, v in pointers.items() if v == callee]
        meta.update(start=callee, target_sha256=digest(native(callee)), comparison=helper_score,
                    rejected_same_size=rejected_helpers, got=got)
        candidates = []
        count = 0
        for q in sorted(frames):
            if frames[q]["end"] - q != len(code):
                continue
            body = native(q)
            if not body.startswith(code[:2]):
                continue
            addr = dest(q, 2)
            if addr != got:
                candidates.append([q, addr])
                continue
            tables = []
            for pos, v in slots.items():
                if v != q:
                    continue
                base = pos-offset
                display = slots.get(base+40)
                if not display or slots.get(display+24) != slots.get(base+32):
                    continue
                if slots.get(display) != slots.get(base) or layout(base) != layout(display):
                    continue
                if not all(slots.get(base+i) in frames for i in (0, 24, 32, 48, 56, 64, 72, 80)):
                    continue
                desc = slots[base+64]
                require(len(native(desc)) == 13 and literal(dest(desc, 3), 40) ==
                        b"description() is deprecated; use Display", "Error description")
                typ = slots[base+56]
                require(len(native(typ)) == 14, "type_id")
                tables.append(dict(base=base, display=display, layout=layout(base), slot=offset,
                                   type_id=literal(dest(typ, 6), 16).hex(), description=desc))
            require(tables, "paired Error references")
            refs = {t["base"]+offset for t in tables}
            if offset == 32:
                refs.update(t["display"]+24 for t in tables)
            require(refs == {pos for pos, v in slots.items() if v == q}, "all references")
            fields = source["relocations"]
            result = compare(code, body, fields)
            require(result["relocation_qualified"] and not result["raw_equal"], "unplaced only")
            for bit in range(48):
                bad = bytearray(body)
                bad[bit//8] ^= 1 << (bit%8)
                require(compare(code, bad, fields)["relocation_qualified"] == (bit >= 16), "mask")
                require((dest(q, 2, bad) == got) == (bit < 16), "destination")
            entry = dict(id=f"node115-error-tail-dispatch-{q:x}", start=q, end=frames[q]["end"],
                         fde=frames[q]["fde"], lsda=frames[q]["lsda"], bytes=len(code),
                         source_offset=len(blob), source_body_sha256=digest(code), target_body_sha256=digest(body),
                         dependency="vendored-crates", roles=[name], comparison=result,
                         relocations=fields, got=got, callee=callee, tables=tables)
            if q in rejected:
                entry.update(previous_rejection=rejected[q])
            records.append(entry)
            blob.extend(code)
            count += 1
        families.append(dict(name=name, source=source, helper=meta, other_tail_jumps=candidates))
        print(name, "descriptors", sum(len(r["tables"]) for r in records if r["roles"] == [name]),
              "FDEs", count, "GOT", hex(got), "helper", hex(callee), "rejected jumps", len(candidates))
    direct = sum(r["comparison"]["raw_equal_bytes"] for r in records)
    outside = sum(r["comparison"]["equal_non_relocation_bytes"] for r in records)
    require((len(records), len(blob), direct, outside) == (9, 54, 19, 18), "coverage")
    require(sum("previous_rejection" in r for r in records) == 4, "previous controls")
    require(sum(len(r["tables"]) for r in records) == 49, "Error pairs")
    print("FDEs", len(records), "bytes", len(blob), "raw", direct, "nonfield", outside,
          "prior controls", sum("previous_rejection" in r for r in records))
    report = dict(target_sha256=TARGET, bodies_sha256=digest(blob), records=records, families=families,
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
