"""Compare complete compiler outputs to node #115 without any placement or normalization."""
import argparse
import subprocess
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

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR = "RE-001-node115-wave20-unattributed-a-census"
HARNESS = "thinlto_sv1"
INPUTS = {
    "Cargo.toml": "da9414d3e40ed6533d009486d6507a9300a5ee1e5b4fea8776a9b83788eb7e27",
    "Cargo.lock": "96e816e7114a7b693aa570896fdd72edcf5f09924e0a4b8b16064d1b8ceb6557",
    "src/main.rs": "9c1811750902c333b62b493b59becc341d6d0aea678235867b2c24d684735557"
}
PROBE = "bb96259b4ca88cf34200f629856c7ea41d966403d44d58c83458e5c0260646d8"
LIB = "d210cc3e538490a181650963aa8f308b5a8999bf2c441a425f1ef848ce37be51"
PINS = {
    "elf-root-visitors": "afccef8358ae7064f8129ca9902f3eba84aedf518c8e5bba0cb750bb6bc08af3",
    "elf-root-shapes": "ae21b549424dc9cbffdf0844b49df27719bda89ae95ceb98fd6829e83919c9fb",
    "elf-root-constructors": "ebbca41f51c37fff73de66b1779a477e8ce9a22b93d1d9c10813966ce94fead2",
    "hashbrown-hyper-raw": "6691dab80b409af04c64beb03c2e8f095fc5cae62a53d9abc8840e55cf311aee",
    "hashbrown-callinput-raw": "ed867515f879119cfc82932c069291c310f330d7d7a8200c52002d46920f8ced",
    "hashbrown-writer-dispatch-raw": "2a22e238db6c098fb43ee0e4253c83cbf2834bd11df1623cb77829c0fe85fdd8",
}
DROPS = {
    0x38ff030: (True, 0x646a9c0, 0x4514b70, 0x45129b0),
    0x4534de0: (False, 0x648edf0, 0x44fe2f0, 0x44fe290),
}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def compiler(target, out):
    require(digest((PACKET / "rows.rs").read_bytes()) == PROBE, "probe")
    deps = target.resolve() / "x86_64-unknown-linux-gnu/release/deps"
    lib = deps / "libbytes-d261ede992934e1d.rlib"
    require(digest(lib.read_bytes()) == LIB, "bytes compiler archive")
    require("59807616e1fa2540724bfbac14d7976d7e4a3860" in
            subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True), "compiler")
    out = out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
                    "-Ccodegen-units=16", "-Csymbol-mangling-version=v0", "-L", "dependency="+str(deps),
                    "-L", "dependency="+str(deps.parents[2]/"release/deps"), "--out-dir", str(out),
                    "--crate-name", "node115_record", "-Clto=thin", "-Csave-temps",
                    "--extern", "bytes="+str(lib), "rows.rs"], cwd=PACKET, check=True)
    methods = {}
    for path in sorted(out.glob("node115_record.node115_record.*.rcgu.o")):
        obj = ELFFile(BytesIO(path.read_bytes()))
        require(obj["e_machine"] == "EM_X86_64" and obj["e_type"] == "ET_REL", "compiler object")
        table = obj.get_section_by_name(".symtab")
        relocs = {s["sh_info"]: s for s in obj.iter_sections() if s["sh_type"] == "SHT_RELA"}
        require(all(s["sh_type"] != "SHT_REL" for s in obj.iter_sections()), "explicit addends")
        for s in table.iter_symbols():
            name = s.name
            if "13drop_in_place" not in name or "14node115_record6Record" not in name:
                continue
            optional = "6option6Option" in name
            idx = s["st_shndx"]
            text = obj.get_section(idx)
            code = text.data()
            require(s["st_info"]["type"] == "STT_FUNC" and text["sh_flags"] & 4 and idx not in relocs
                    and not s["st_value"] and s["st_size"] == len(code) == (30 if optional else 21),
                    "complete unrelocated compiler section")
            tables = []
            for key, rel in relocs.items():
                data = obj.get_section(key)
                if not data.name.startswith(".data.rel.ro.") or data["sh_size"] != 40:
                    continue
                entries = list(rel.iter_relocations())
                first = table.get_symbol(entries[0]["r_info_sym"])
                if first["st_shndx"] != idx:
                    continue
                require(not first["st_value"] and [r["r_offset"] for r in entries] == [0, 24, 32]
                        and all(r["r_info_type"] == 1 and not r["r_addend"] for r in entries),
                        "compiler dispatch entries")
                require(struct.unpack("<5Q", data.data()) == (0, 88, 8, 0, 0), "compiler layout")
                tables.append(data.name)
            require(optional not in methods and len(tables) == 1, "unique projected drop")
            methods[optional] = code, dict(member=path.name, symbol=name, layout=[88, 8], table=tables[0])
    require(set(methods) == {False, True}, "both layouts")
    return methods


def earlier(folder):
    for name, pin in INPUTS.items():
        require(digest((folder / PRIOR / "harness" / HARNESS / name).read_bytes()) == pin, name)
    records = {}
    for name, pin in PINS.items():
        raw = (folder / ("RE-002-node115-"+name) / "records.json").read_bytes()
        require(digest(raw) == pin, "prior records "+name)
        packet = json.loads(raw)
        require(packet["target_sha256"] == TARGET, "earlier digest")
        records[name] = packet
    return records


def unique(rows, v):
    row, = [r for r in rows if r["start"] == v]
    return row


def analyze(args):
    source = compiler(args.target, args.build)
    prior = earlier(args.prior)
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "target")
    obj = ELFFile(BytesIO(image))
    frames = {r["start"]: r for r in fde_extents(image)[1] if r["section"] == ".text"}
    text = obj.get_section_by_name(".text")
    bias = text["sh_offset"] - text["sh_addr"]
    ro = obj.get_section_by_name(".data.rel.ro")
    delta = ro["sh_offset"] - ro["sh_addr"]
    slots = {q: v for q, k, v in struct.iter_unpack("<QQq", obj.get_section_by_name(".rela.dyn").data())
             if k == 8 and ro["sh_addr"] <= q < ro["sh_addr"]+ro["sh_size"]}
    reverse = defaultdict(list)
    for q, v in slots.items():
        reverse[v].append(q)

    def native(v):
        return image[bias+v:bias+frames[v]["end"]]

    def layout(base):
        require(ro["sh_addr"] <= base <= ro["sh_addr"]+ro["sh_size"]-40, "table")
        return list(struct.unpack_from("<QQ", image, delta+base+8))

    def anchor(name, v):
        row = unique(prior[name]["records"], v)
        require(row["end"] == frames[v]["end"] and digest(native(v)) == row["sha256"], "prior anchor")
        return row

    def edges(name, v):
        row = anchor(name, v)
        model = prior[name]["models"][row["model"]]
        fields = model["fields"]
        code = native(v)
        actual = []
        for r in fields:
            off = r["offset"]
            require(r["kind"] in (2, 4) and r["addend"] == -4, "relative edge")
            actual.append(v+off+4+struct.unpack_from("<i", code, off)[0])
        require(row["edges"] == actual, "earlier edge order")
        outside = {i for r in fields for i in range(r["offset"], r["offset"]+4)}
        old = bytes.fromhex(model["body"])
        require(len(old) == len(code) and all(b == code[i] for i, b in enumerate(old) if i not in outside),
                "prior visitor body")
        return actual, model

    full, record = edges("elf-root-visitors", 0x44fe2f0)
    option, wrapper = edges("elf-root-shapes", 0x4514b70)
    require((record["size"], record["align"]) == (88, 8) and wrapper["shape"] == "Option"
            and wrapper["receiver"] == [88, 8] and option[0] == 0x648edf0, "option points to record")
    require(native(0x4514b70)[7:13] == b"\x48\x83\x3f\x00\x74\x2d", "first word option test")
    fields = []
    visitor = native(0x44fe2f0)
    for i, (site, offset) in enumerate([(10, 32), (31, 80), (52, 64), (73, 72), (94, 0)]):
        if offset:
            require(visitor[site:site+4] == b"\x48\x8d\x4f"+bytes([offset]), "field address")
        else:
            require(visitor[site:site+5] == b"\x48\x89\x7c\x24\x48", "first field address")
        spec = record["fields"][i]["vtable"]
        require(layout(full[i]) == spec[1:] and spec[0] == i, "child size and alignment")
        child = slots.get(full[i])
        require(child == (None if offset else 0x44e1ab0), "sole nontrivial child")
        fields.append(dict(offset=offset, table=full[i], layout=spec[1:], drop=child))
    require([x["layout"] for x in fields] == [[32, 1], [4, 4], [8, 8], [8, 8], [32, 8]],
            "projected field layouts")
    child = unique(prior["hashbrown-hyper-raw"]["records"], 0x44e1ab0)
    require(child["layout"]["slot"] == full[4] == 0x648dda8 and native(0x44e1ab0) == source[False][0]
            and child["target_body_sha256"] == digest(native(0x44e1ab0)), "independent field drop")
    old = {
        0x4534de0: unique(prior["hashbrown-hyper-raw"]["excluded"], 0x4534de0),
        0x38ff030: unique(prior["hashbrown-callinput-raw"]["excluded"], 0x38ff030),
    }
    require(old[0x38ff030]["previous"] ==
            unique(prior["hashbrown-writer-dispatch-raw"]["excluded"], 0x38ff030), "original negatives")
    records, bodies = [], bytearray()
    for v, (optional, table, visit, ctor) in DROPS.items():
        code, origin = source[optional]
        f = frames[v]
        require(reverse[v] == [table] and layout(table) == [88, 8] and slots[table+24] == visit
                and slots[table+32] == ctor, "target dispatch")
        descriptor = anchor("elf-root-constructors", ctor)
        require([table, v, 88, 8, visit] in descriptor["descriptors"]
                and descriptor["count"] == (2 if optional else 5), "earlier descriptor")
        require(code == native(v) and digest(code) == old[v]["target_body_sha256"]
                and old[v]["end"] == f["end"] and old[v]["fde"] == f["fde"], "exact compiler comparison")
        aliases = []
        for q, sibling in frames.items():
            if q == v or sibling["end"]-q != len(code) or native(q) != code:
                continue
            require(reverse[q] and all(layout(t) == [32, 8] for t in reverse[q]), "other receiver")
            aliases.append(dict(start=q, tables=reverse[q], layout=[32, 8]))
        require(len(aliases) == (3 if optional else 21), "same-byte exclusions")
        for i in range(8*len(code)):
            bad = bytearray(code)
            bad[i//8] ^= 1 << (i%8)
            require(bad != native(v) and digest(bad) != digest(native(v)), "bit control")
        require(code[:-1] != native(v) and code+b"\0" != native(v), "extent controls")
        records.append(dict(id=f"node115-root-drops-raw-{v:x}", dependency="rust-core", role="option" if optional
                            else "record", start=v, end=f["end"], fde=f["fde"], lsda=f["lsda"], bytes=len(code),
                            compiler=origin, descriptor=table, visitor=visit, constructor=ctor,
                            source_offset=len(bodies), source_body_sha256=digest(code),
                            target_body_sha256=digest(native(v)), raw_equal_bytes=len(code), relocation_bytes=0,
                            previous_exclusion=old[v], excluded=aliases, controls=8*len(code)+2))
        bodies.extend(code)
    report = dict(target_sha256=TARGET, bodies_sha256=digest(bodies), records=records, previous=PINS,
                  record_fields=fields, child=child, option_edges=option, visitor_edges=full)
    print("2 FDEs, 51/51 raw bytes, 24 aliases excluded, 408 bit and 4 extent controls")
    return {"bodies.bin": bytes(bodies), "records.json": (json.dumps(report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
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
