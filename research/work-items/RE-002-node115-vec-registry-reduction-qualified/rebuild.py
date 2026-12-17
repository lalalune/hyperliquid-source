"""Compare the unmodified #115 Vec::dedup_by objects with the earlier unequal extent."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/"tools"))
from byte_progress import compare
from fde_extents import fde_extents

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ORIGINAL = "RE-007-node115-dex-registry-identity-batch-1"
PROBE = "RE-002-node115-vec-registry-reduction-link"
ID = "node115-i3920-registry-collect-231ab80"
V = 0x231ab80
PINS = {
    ORIGINAL+"/collect.bin": "470c5d2c0d0758d4f52665eebdc71fa356ecd85663b150ee36616df74f06dd0b",
    ORIGINAL+"/collect.json": "331bbda06dc12c70c029ee1eebe88d75c8c2d0cf02dd313e0d3d0131689c9cf2",
    PROBE+"/row.rs": "ce6bc60816a5c3d9753482973331927f054b17131f109b83aeff30c9a6931ba2",
    PROBE+"/compiler-code.bin": "9cb73365c75b48133ddacbb2d0b1cde5787792926ee297211c0080fb66470f73",
    PROBE+"/alternatives.bin": "5f4c3531781b2b9142c5727479bc748a52e25a4613a701a2d07eea366b963619",
    PROBE+"/linked-code.bin": "967c59dd4814cf96820699f72c21f3f70846700527fc639572aaf10059755495",
    PROBE+"/linked-comparison.json": "535635fce290d4eb98ab65c60f90f605981ac8b6ed03d5652182ca13dde94c8b",
}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def compiler(build, tag, extent=498):
    matches = []
    for path in sorted((build/"object"/tag).glob("*.o")):
        obj = ELFFile(BytesIO(path.read_bytes()))
        require(obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64", "release objects")
        table = obj.get_section_by_name(".symtab")
        for symbol in table.iter_symbols():
            if symbol["st_size"] != extent or symbol["st_info"]["type"] != "STT_FUNC" or "8dedup_by17h" not in symbol.name:
                continue
            idx = symbol["st_shndx"]
            section = obj.get_section(idx)
            code = section.data()
            require(symbol["st_value"] == 0 and symbol["st_size"] == len(code) and
                    section["sh_flags"] & 4, "complete section")
            rel, = [r for r in obj.iter_sections() if r["sh_type"] in ("SHT_REL", "SHT_RELA") and
                    r["sh_info"] == idx]
            fields, names = [], []
            for r in rel.iter_relocations():
                i = r["r_offset"]
                require((r["r_info_type"], r["r_addend"]) == (9, -4) and
                        code[i-2:i+4] == bytes.fromhex("ff1500000000"), "GOTPCREL placeholder")
                fields.append(dict(offset=i, width=4, kind=9, addend=-4))
                names.append(table.get_symbol(r["r_info_sym"]).name)
            require(names == ["bcmp", "_rjem_sdallocx", "_rjem_sdallocx"]*2, "external references")
            matches.append((code, dict(symbol=symbol.name, member=path.name, relocations=fields, symbols=names)))
    result, = matches
    return result


def results(args):
    archives = {}
    for name, expected in PINS.items():
        raw = (args.prior/name).read_bytes()
        require(digest(raw) == expected, name)
        archives[name] = raw
    old = json.loads(archives[ORIGINAL+"/collect.json"])
    study = json.loads(archives[PROBE+"/linked-comparison.json"])
    prior = old["unmatched_extent"]
    require(prior == study["prior_candidate"], "original comparison")
    original = archives[ORIGINAL+"/collect.bin"][prior["source_offset"]:]
    variants = archives[PROBE+"/alternatives.bin"]
    code, info = compiler(args.build, "ordered")
    require(code == archives[PROBE+"/compiler-code.bin"] and len(code) == 498, "compiler bytes")
    controls = {}
    for entry in study["alternatives"]:
        tag, n, off = entry["tag"], entry["length"], entry["offset"]
        other, meta = compiler(args.build, tag, n)
        require(len(other) == n and digest(other) == entry["sha256"] and
                other == variants[off:off+n] and meta["symbol"] == entry["symbol"], "preserved variant")
        if tag == "prior":
            require(original == other and n == prior["source_length"] == 491 and
                    digest(other) == prior["source_body_sha256"], "unequal prior")
            require([dict(offset=f["offset"], width=4, type=9, addend=-4) for f in meta["relocations"]] ==
                    prior["object_relocations"], "prior fields")
        if tag == "array":
            require(code == other and meta["relocations"] == info["relocations"], "alias")
        else:
            require(len(other) != len(code), "extent control")
        controls[tag] = dict(**meta, length=n, source_body_sha256=digest(other), same_extent=(n == 498))
    require({k: r["length"] for k, r in controls.items()} ==
            dict(array=498, prior=491, keep_first=341, whole=504), "all alternatives")
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET == old["target_sha256"] == study["target_sha256"], "ELF")
    frames = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    base = text["sh_offset"] - text["sh_addr"]
    caller, = [r for r in old["records"] if r["start"] == 0x2cf9fd0]
    outside = image[base+caller["start"]:base+caller["end"]]
    require(frames[caller["start"]]["end"] == caller["end"] and digest(outside) == caller["target_body_sha256"] and
            outside[239] == 0xe8 and caller["start"]+244+struct.unpack_from("<i", outside, 240)[0] == V,
            "collector call")
    target = image[base+V:base+V+len(code)]
    require(prior["start"] == V and frames[V]["end"] == V+len(code) == prior["end"] and
            digest(target) == prior["target_body_sha256"], "original FDE")
    linked = archives[PROBE+"/linked-code.bin"]
    history, = study["records"]
    require(linked == target and history["id"] == ID and history["start"] == V and
            history["end"] == V+len(target) and history["compiler_sha256"] == digest(code) and
            history["linked_sha256"] == digest(linked), "placed history")
    fields = info["relocations"]
    require([dict(offset=f["offset"], kind=f["kind"], addend=f["addend"], width=4)
             for f in history["fields"]] == fields and [f["name"] for f in history["fields"]] == info["symbols"],
            "historical geometry")
    for f in history["fields"]:
        i = f["offset"]
        require(int.from_bytes(linked[i:i+4], "little", signed=True) ==
                f["destination"]+f["addend"]-V-i, "archived placement")
    result = compare(code, target, fields)
    differences = [f["offset"]+j for f in fields for j in range(4)]
    require(result["relocation_qualified"] and not result["raw_equal"] and result["raw_equal_bytes"] == 474 and
            result["raw_difference_offsets"] == differences, "qualified only")
    for i in range(len(fields)):
        require(not compare(code, target, fields[:i]+fields[i+1:])["relocation_qualified"], "missing field")
    for j in range(len(code)):
        corrupted = bytearray(code)
        corrupted[j] ^= 1
        require(compare(corrupted, target, fields)["relocation_qualified"] == (j in differences), "edit")
    row = dict(id=ID, start=V, end=V+len(code), source_offset=0, source_body_sha256=digest(code),
               target_body_sha256=digest(target), fde=frames[V]["fde"], dependency="rust-alloc",
               caller=caller["start"], comparison=result, **info)
    report = dict(target_sha256=TARGET, records=[row], inputs=PINS, prior_candidate=prior,
                  prior_placement=dict(sha256=digest(linked), fields=history["fields"]), controls=controls)
    return {"bodies.bin": code, "records.json": (json.dumps(report, sort_keys=True, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=HERE.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in results(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require(data == (HERE/name).read_bytes(), "replay drift "+name)
        print(digest(data), name)
    print(TARGET, ID, "474/498 raw bytes, 474/474 outside 6 fields, no raw match")
