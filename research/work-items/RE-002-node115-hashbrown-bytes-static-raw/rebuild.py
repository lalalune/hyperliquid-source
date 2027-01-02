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
OBJECT = "40e0786246bf0ec1f6f87dbb94cb044fb59d769d791bd8b0177599f0c83fd588"
ROLES = {0: "static_clone", 8: "static_to_vec", 16: "static_to_mut", 24: "static_is_unique", 32: "static_drop"}
EXISTING = {
    0x161beb0: "node115-bytes-block-161beb0", 0x161bce0: "node115-bytes-block-161bce0",
    0x15c3470: "node115-async-write-raw-15c3470", 0x2e22480: "node115-async-write-raw-2e22480",
}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def compiler(path):
    raw = path.read_bytes()
    require(digest(raw) == OBJECT, "locked compiler object")
    obj = ELFFile(BytesIO(raw))
    require(obj["e_machine"] == "EM_X86_64" and obj["e_type"] == "ET_REL", "compiler ELF")
    syms = obj.get_section_by_name(".symtab")
    rel = {r["sh_info"]: r for r in obj.iter_sections() if r["sh_type"] == "SHT_RELA"}
    require(all(r["sh_type"] != "SHT_REL" for r in obj.iter_sections()), "explicit addends")
    tables = []
    for index, section in rel.items():
        desc = obj.get_section(index)
        if desc.data_size != 40 or not desc.name.startswith(".data.rel.ro."):
            continue
        entries = list(section.iter_relocations())
        slots = {r["r_offset"]: syms.get_symbol(r["r_info_sym"]) for r in entries}
        if slots.keys() != ROLES.keys() or not all(role in slots[k].name for k, role in ROLES.items()):
            continue
        require(desc.data() == bytes(40) and len(entries) == 5 and
                all(r["r_info_type"] == 1 and not r["r_addend"] for r in entries), "compiler table")
        tables.append((index, desc.name, slots))
    (table, name, slots), = tables
    methods, symbols = {}, {}
    for k, sym in slots.items():
        index = sym["st_shndx"]
        section = obj.get_section(index)
        code = section.data()
        require(sym["st_info"]["type"] == "STT_FUNC" and not sym["st_value"] and
                sym["st_size"] == len(code) and section["sh_flags"] & 4, "whole method")
        refs = []
        if index in rel:
            for r in rel[index].iter_relocations():
                refs.append(dict(offset=r["r_offset"], kind=r["r_info_type"], width=4, addend=r["r_addend"]))
                if k == 0:
                    target = syms.get_symbol(r["r_info_sym"])
                    require(target["st_shndx"] == table and not target["st_value"], "clone self-reference")
        if k == 0:
            require(refs == [dict(offset=22, kind=2, width=4, addend=-4)], "clone PC32")
        if k in (24, 32):
            require(not refs, "unmodified method")
        methods[k] = code
        symbols[k] = dict(role=ROLES[k], symbol=sym.name, bytes=len(code),
                          sha256=digest(code), relocations=refs)
    return methods, dict(member=path.name, sha256=OBJECT, table=name, methods=symbols)


def analyze(args):
    prior = args.prior / PRIOR
    root = prior / "harness" / HARNESS
    require(all(digest((root / name).read_bytes()) == pin for name, pin in INPUTS.items()), "inputs")
    negative = (prior / "rejections.json").read_bytes()
    require(digest(negative) == REJECTED, "Wave 20 rejections")
    previous = {r[0]: r for r in json.loads(negative)["rows"]}
    path, = sorted((args.target / "x86_64-unknown-linux-gnu/release/deps").glob(
        HARNESS+"-*.bytes-*.bytes.*-cgu.1.rcgu.o.rcgu.o"))
    code, source = compiler(path)
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "target")
    obj = ELFFile(BytesIO(image))
    frames = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}
    text = obj.get_section_by_name(".text")
    bias = text["sh_offset"] - text["sh_addr"]
    ro = obj.get_section_by_name(".data.rel.ro")
    slots = {q: v for q, kind, v in struct.iter_unpack("<QQq", obj.get_section_by_name(".rela.dyn").data())
             if kind == 8 and ro["sh_addr"] <= q < ro["sh_addr"]+ro["sh_size"]}

    def native(v):
        return image[bias+v:bias+frames[v]["end"]]

    def score(k, v):
        return compare(code[k], native(v), source["methods"][k]["relocations"])

    def self_reference(v):
        data = native(v)
        require(data[19:22] == b"\x48\x8d\x0d", "RIP-relative lea")
        return v+26+struct.unpack_from("<i", data, 22)[0]

    # The native clone identifies a table without using either short method.
    clone_starts = {v for v, f in frames.items() if f["end"] == v+len(code[0]) and
                    score(0, v)["relocation_qualified"]}
    matched, failed, selected = [], [], {}
    for v in sorted(clone_starts):
        base = self_reference(v)
        if slots.get(base) != v or not all(slots.get(base+k) in frames for k in ROLES):
            failed.append(dict(start=v, base=base, reason="no five-way clone self-reference"))
            continue
        entries = {k: slots[base+k] for k in ROLES}
        if not all(len(native(q)) == len(code[k]) and score(k, q)["relocation_qualified"]
                   for k, q in entries.items()):
            failed.append(dict(start=v, base=base, entries=entries, reason="method mismatch"))
            continue
        require((entries[8], entries[16]) == (0x161be20, 0x161bd80), "to_vec / to_mut pair")
        matched.append(dict(base=base, entries=entries, clone_sha256=digest(native(v)), comparison=score(0, v)))
        for k in (24, 32):
            q = entries[k]
            require(code[k] == native(q) and q not in selected, "unique complete raw method")
            selected[q] = (k, base)
    require(not failed and len(matched) == 56 and len(selected) == 112 and EXISTING.keys() <= selected.keys(), "tables")
    bases = {q-8 for q, v in slots.items() if v == 0x161be20 and slots.get(q+8) == 0x161bd80}
    require(bases == {t["base"] for t in matched}, "independent converter census")
    for t in matched:
        v = t["entries"][0]
        require(all(slots[b] != v for b in bases if b != t["base"]), "other table clone")
    aliases = {k: sorted(v for v, f in frames.items() if f["end"] == v+len(code[k]) and native(v) == code[k]
                         and v not in selected) for k in (24, 32)}
    require((len(aliases[24]), len(aliases[32])) == (133, 76), "other short aliases")
    records, blob = [], bytearray()
    for v, (k, base) in sorted(selected.items()):
        if v in EXISTING:
            continue
        section = code[k]
        frame = frames[v]
        for bit in range(8*len(section)):
            bad = bytearray(section)
            bad[bit//8] ^= 1 << (bit%8)
            require(bad != native(v) and digest(bad) != digest(native(v)), "bit control")
        require(section[:-1] != native(v) and section+b"\0" != native(v), "extent controls")
        row = dict(id=f"node115-bytes-static-raw-{v:x}", start=v, end=frame["end"],
                   fde=frame["fde"], lsda=frame["lsda"], source_offset=len(blob),
                   bytes=len(section), raw_equal_bytes=len(section), relocation_bytes=0,
                   source_body_sha256=digest(section), target_body_sha256=digest(native(v)),
                   dependency="vendored-crates", method=ROLES[k], slot=k, table=base)
        if v in previous:
            row.update(previous_rejection=previous[v])
        records.append(row)
        blob.extend(section)
    require(len(records) == 108 and len(blob) == 214, "scope")
    require(sum("previous_rejection" in r for r in records) == 66, "prior controls")
    print("108 FDEs, 214/214 raw, 56 self-referencing five-method tables")
    print("1712 bit and 216 extent mutations rejected,", sum("previous_rejection" in r for r in records),
          "prior rejections")
    evidence = {k: dict(start=v, sha256=digest(native(v)), comparison=score(k, v))
                for k, v in [(8, 0x161be20), (16, 0x161bd80)]}
    report = dict(target_sha256=TARGET, bodies_sha256=digest(blob), records=records, compiler=source,
                  tables=matched, converters=evidence, prior=EXISTING, failed=failed,
                  excluded_aliases=aliases, prior_rejections_sha256=REJECTED)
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
