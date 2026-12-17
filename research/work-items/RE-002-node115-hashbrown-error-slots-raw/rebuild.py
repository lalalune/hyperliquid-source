"""Rebuild std::error::Error tables and verify their short methods in node #115."""
import argparse
from collections import defaultdict
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents
from byte_progress import compare

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PROBE = "16a57cc7891a299cf1f11018b674ff7b4204e82d28331366ed0d3937ec031ca6"
OBJECT = "7b6c0fc9f7e5ddaad99a33f68634c988e8408ca53f10f702e26f2ffda88542d2"
PRIOR = "RE-001-node115-wave20-unattributed-a-census"
REJECTED = "b172bb6a5cc0a60cbdf82250669e4d5da4858ae22c7cfe9841db5c904f407393"
ROLES = {48: "source", 72: "cause", 80: "provide"}
EXISTING = {
    0x14c58a0: "node115-tokio-vtable-14c58a0",
    0x17414d0: "node115-tokio-vtable-17414d0",
    0x2cac6d0: "node115-tokio-vtable-2cac6d0",
    0x5cad620: "node115-writer-5cad620",
    0x5cad630: "node115-writer-5cad630",
    0x5cf5d80: "node115-tokio-semaphore-5cf5d80",
    0x5cf5d90: "node115-tokio-semaphore-5cf5d90",
    0x5d00f90: "node115-openssl-error-5d00f90",
    0x5d01460: "node115-openssl-error-5d01460",
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def build(out):
    require(digest((PACKET / "errors.rs").read_bytes()) == PROBE, "probe source")
    compiler = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    require("59807616e1fa2540724bfbac14d7976d7e4a3860" in compiler, "compiler")
    out.mkdir(parents=True, exist_ok=False)
    subprocess.run(["rustc", "+1.95.0", "--crate-name", "node115_errors", "--edition=2024",
                    "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=1", "--emit=obj",
                    "--out-dir", str(out.resolve()), "errors.rs"], cwd=PACKET, check=True)
    raw = (out / "node115_errors.o").read_bytes()
    require(digest(raw) == OBJECT, "compiler output")
    print(digest(raw), "node115_errors.o")
    return ELFFile(BytesIO(raw))


def source_tables(obj):
    require(obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64", "compiler object")
    syms = obj.get_section_by_name(".symtab")
    rel = {s["sh_info"]: s for s in obj.iter_sections() if s["sh_type"] == "SHT_RELA"}
    require(all(s["sh_type"] != "SHT_REL" for s in obj.iter_sections()), "explicit addends")

    def table(idx):
        sec = obj.get_section(idx)
        sites = list(rel[idx].iter_relocations())
        require(all(r["r_info_type"] == 1 and not r["r_addend"] for r in sites), "absolute table slots")
        slots = {r["r_offset"]: syms.get_symbol(r["r_info_sym"]) for r in sites}
        require(len(slots) == len(sites), "unique slots")
        return struct.unpack_from("<QQ", sec.data(), 8), slots

    def name(s):
        return s.name or obj.get_section(s["st_shndx"]).name.removeprefix(".text.")

    def method(s):
        idx = s["st_shndx"]
        sec = obj.get_section(idx)
        code = sec.data()
        fn, = syms.get_symbol_by_name(name(s))
        require(fn["st_info"]["type"] == "STT_FUNC" and fn["st_shndx"] == idx and not fn["st_value"]
                and fn["st_size"] == len(code) and sec["sh_flags"] & 4, "complete STT_FUNC")
        return code

    def literal(s, offset, size):
        r, = rel[s["st_shndx"]].iter_relocations()
        require(r["r_info_type"] == 2 and r["r_offset"] == offset and r["r_addend"] == -4, "PC32")
        ref = syms.get_symbol(r["r_info_sym"])
        raw = obj.get_section(ref["st_shndx"]).data()
        start = ref["st_value"]
        value = raw[start:start+size]
        require(len(value) == size, "complete literal")
        return value

    probes = {}
    for i, section in rel.items():
        tag = re.search(r"node115_errors\d+([a-z0-9_]+)17h", obj.get_section(i).name)
        if tag:
            for r in section.iter_relocations():
                ref = syms.get_symbol(r["r_info_sym"])
                if isinstance(ref["st_shndx"], int):
                    probes[ref["st_shndx"]] = tag.group(1)
    tables = {}
    for idx in rel:
        sec = obj.get_section(idx)
        if not sec.name.startswith(".data.rel.ro.") or sec.data_size != 88:
            continue
        layout, slots = table(idx)
        if 56 not in slots or "Error7type_id" not in name(slots[56]):
            continue
        aux_layout, display = table(slots[40]["st_shndx"])
        require(set(slots) - {0} == set(range(24, 88, 8)) and set(display) - {0} == {24},
                "full Error and Display tables")
        require(aux_layout == layout and name(slots[32]) == name(display[24])
                and (0 in slots) == (0 in display)
                and (0 not in slots or name(slots[0]) == name(display[0])), "Display agreement")
        ident = literal(slots[56], 6, 16).hex()
        description = literal(slots[64], 3, 40)
        require(ident not in tables and description == b"description() is deprecated; use Display", "type data")
        codes = {k: method(slots[k]) for k in (48, 56, 64, 72, 80) if slots[k]["st_shndx"] != "SHN_UNDEF"}
        for k in ROLES:
            if k in codes:
                require(slots[k]["st_shndx"] not in rel and
                        ("Error5cause" in name(slots[k]) or "Error7provide" in name(slots[k])), "raw method")
        probe = probes.get(idx)
        require(probe and (probe != "boxed" or "StringError" in name(slots[24])), "probe identity")
        entry = dict(probe=probe, layout=layout, table=sec.name, methods={k: name(s) for k, s in slots.items()},
                     type_id=ident, description=description.hex(), bytes={k: c.hex() for k, c in codes.items()})
        tables[ident] = (codes, entry)
    require(len(tables) == 14, "compiler identities")
    return tables


def analyze(args):
    tables = source_tables(build(args.build))
    data = (args.prior / PRIOR / "rejections.json").read_bytes()
    require(digest(data) == REJECTED, "Wave 20 negatives")
    previous = {r[0]: r for r in json.loads(data)["rows"]}
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "target")
    obj = ELFFile(BytesIO(image))
    frames = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}
    text = obj.get_section_by_name(".text")
    bias = text["sh_offset"]-text["sh_addr"]
    literals = obj.get_section_by_name(".rodata")
    ro = obj.get_section_by_name(".data.rel.ro")
    delta = ro["sh_offset"]-ro["sh_addr"]
    slots = {q: v for q, kind, v in struct.iter_unpack("<QQq", obj.get_section_by_name(".rela.dyn").data())
             if kind == 8 and ro["sh_addr"] <= q < ro["sh_addr"]+ro["sh_size"]}

    def native(v):
        return image[bias+v:bias+frames[v]["end"]]

    def layout(q):
        return struct.unpack_from("<QQ", image, q+delta+8)

    def literal(v, offset, size):
        dest = v+offset+4+struct.unpack_from("<i", native(v), offset)[0]
        require(literals["sh_addr"] <= dest <= literals["sh_addr"]+literals["sh_size"]-size, "rodata")
        start = dest-literals["sh_addr"]+literals["sh_offset"]
        return dest, image[start:start+size]

    accepted, excluded, methods = [], [], defaultdict(list)
    for q, v in sorted(slots.items()):
        if v not in frames or frames[v]["end"]-v != 13 or native(v)[:3] != b"\x48\x8d\x05":
            continue
        base = q-64
        if not all(slots.get(base+k) in frames for k in (24, 32, 48, 56, 64, 72, 80)):
            continue
        display = slots.get(base+40)
        if not display or slots.get(display+24) != slots[base+32]:
            continue
        tid = slots[base+56]
        if len(native(tid)) != 14:
            continue
        tid_address, raw = literal(tid, 6, 16)
        ident = raw.hex()
        if ident not in tables:
            excluded.append(dict(base=base, type_id=ident))
            continue
        code, source = tables[ident]
        require(layout(base) == layout(display) == source["layout"] and slots.get(base) == slots.get(display)
                and (base in slots) == (0 in source["methods"]), "receiver and drop")
        desc_address, text_value = literal(v, 3, 40)
        require(text_value.hex() == source["description"], "description bytes")
        witnesses = {}
        for k, offset in ((56, 6), (64, 3)):
            addr = slots[base+k]
            check = compare(code[k], native(addr), [dict(kind=2, width=4, addend=-4, offset=offset)])
            require(check["relocation_qualified"] and not check["raw_equal"], "literal accessor")
            witnesses[k] = dict(start=addr, target_sha256=digest(native(addr)), comparison=check)
        evidence = dict(base=base, display=display, type_id=ident, probe=source["probe"],
                        type_id_address=tid_address, description_address=desc_address, accessors=witnesses,
                        pointers={k: slots[base+k] for k in source["methods"]})
        accepted.append(evidence)
        for k, role in ROLES.items():
            if k not in code:
                require(source["probe"] == "io" and k != 80, "external method")
                continue
            addr = slots[base+k]
            require(code[k] == native(addr), "complete raw entry")
            methods[addr].append(dict(base=base, slot=k, role=role, type_id=ident))
    used = {t["type_id"] for t in accepted}
    print("accepted", len(accepted), "types", len(used), "other descriptors", len(excluded),
          "methods", len(methods), "probes", sorted({t["probe"] for t in accepted}))
    require(len(accepted) == 32 and len(used) == 9 and EXISTING.keys() <= methods.keys(), "accepted scope")
    require(len(excluded) == 132 and len(methods) == 48, "candidate scope")
    for item in accepted:
        tid = bytes.fromhex(item["type_id"])
        for bit in range(128):
            changed = bytearray(tid)
            changed[bit//8] ^= 1 << (bit%8)
            require(changed.hex() not in tables, "mutated type ID")
    records, blob = [], bytearray()
    for v, refs in sorted(methods.items()):
        if v in EXISTING:
            continue
        ref = refs[0]
        code = tables[ref["type_id"]][0][ref["slot"]]
        target = native(v)
        require(code == target and digest(code) == digest(target), "hash and full bytes")
        for bit in range(8*len(code)):
            bad = bytearray(code)
            bad[bit//8] ^= 1 << (bit%8)
            require(bad != target and digest(bad) != digest(target), "bit corruption")
        require(code[:-1] != target and code+b"\0" != target, "extent controls")
        frame = frames[v]
        row = dict(id=f"node115-error-slots-raw-{v:x}", start=v, end=frame["end"],
                   fde=frame["fde"], lsda=frame["lsda"], source_offset=len(blob),
                   bytes=len(code), raw_equal_bytes=len(code), relocation_bytes=0,
                   source_body_sha256=digest(code), target_body_sha256=digest(target),
                   dependency="rust-core", roles=sorted({r["role"] for r in refs}), references=refs)
        if v in previous:
            row.update(previous_rejection=previous[v])
        records.append(row)
        blob.extend(code)
    require((len(records), len(blob)) == (39, 83), "scope")
    require(sum("previous_rejection" in r for r in records) == 26, "prior control count")
    print("4096 single-bit TypeId changes rejected")
    print("39 FDEs, 83/83 raw bytes, 664 bit and 78 extent controls,",
          sum("previous_rejection" in r for r in records), "prior controls")
    report = dict(target_sha256=TARGET, bodies_sha256=digest(blob), records=records, object_sha256=OBJECT,
                  compiler_tables={k: t for k, (_, t) in tables.items()}, native=accepted, prior=EXISTING,
                  excluded=excluded, prior_rejections_sha256=REJECTED)
    return {"bodies.bin": bytes(blob), "records.json": (json.dumps(report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in analyze(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift "+name)
        print(digest(data), name)
