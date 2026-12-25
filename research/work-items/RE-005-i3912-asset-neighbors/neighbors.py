"""Two complete #115 Rust serializers with independent relocation witnesses."""
from collections import Counter
from pathlib import Path
import argparse
import importlib.util
import json
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OLDER = HERE.parent / "RE-005-i3912-register-asset2-content"
spec = importlib.util.spec_from_file_location("request2_probe", OLDER / "replay.py")
other = importlib.util.module_from_spec(spec)
spec.loader.exec_module(other)
require, digest, readers, SHA = other.require, other.digest, other.readers, other.SHA
other.ROLE = ROLE = other.ROLE.replace("RegisterAssetRequest2", "RegisterAssetRequest")
# start, end, FDE, LSDA, raw equal, fixed equal
CASES = {
    "json": (0x46ada30, 0x46ae059, 0x12bb2c8, 0x347370, 1413, 1405),
    "rmp": (0x46ae060, 0x46ae709, 0x12bb314, 0x3473f8, 1540, 1533),
}
CIE = 0x103d604
DROP = "drop_in_place::<Content>"
MARGIN = "<SerializeStruct<Error> as SerializeStruct>::serialize_field::<Unvalidated<MarginTableId>>"
OLD_START = 0x46afc60


def word(data, pos):
    return struct.unpack_from("<i", data, pos)[0]


def func(image, start):
    return image.read(start, image.fdes[start] - start, ".text")


def symbol_name(elf, symbol):
    return symbol.name or elf.get_section(symbol["st_shndx"]).name


def object_records(directory):
    """Export the original STT_FUNC and SHT_RELA fields without masking or placement."""
    found = []
    for obj in sorted((directory / "objects").glob("rareq.rareq.*.rcgu.o")):
        with obj.open("rb") as stream:
            elf = ELFFile(stream)
            require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "object kind")
            symtab = elf.get_section_by_name(".symtab")
            for sym in symtab.iter_symbols():
                if (sym["st_info"]["type"] != "STT_FUNC" or sym["st_shndx"] == "SHN_UNDEF" or
                        "20RegisterAssetRequestNt" not in sym.name or "ContentSerializer" not in sym.name):
                    continue
                text = elf.get_section(sym["st_shndx"])
                rela = elf.get_section_by_name(".rela" + text.name)
                require(sym["st_value"] == 0 and sym["st_size"] == text["sh_size"] and
                        rela["sh_type"] == "SHT_RELA" and rela["sh_info"] == sym["st_shndx"], "whole function")
                entries = []
                for r in rela.iter_relocations():
                    ref = symtab.get_symbol(r["r_info_sym"])
                    entries.append(dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"],
                                        width=4, symbol=symbol_name(elf, ref)))
                frame = elf.get_section_by_name(".eh_frame").data()
                frames = {r["r_offset"]: (r["r_info_type"], r["r_addend"],
                          symbol_name(elf, symtab.get_symbol(r["r_info_sym"])))
                          for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()}
                fde, = [at-8 for at, val in frames.items() if val == (2, 0, text.name)]
                cie = fde + 4 - word(frame, fde + 4)
                require(frames[fde+17] == (2, 0, ".gcc_except_table." + sym.name) and
                        frames[cie+19] == (2, 0, "DW.ref.rust_eh_personality"), "frame relocations")
                lsda = elf.get_section_by_name(".gcc_except_table." + sym.name)
                require(elf.get_section_by_name(".rela" + lsda.name) is None, "unrelocated LSDA")
                found.append(dict(object=obj.name, object_sha256=digest(obj.read_bytes()), symbol=sym.name,
                                  size=sym["st_size"], body_sha256=digest(text.data()), rela=entries,
                                  cie=frame[cie:cie+4+word(frame, cie)].hex(), cie_offset=cie,
                                  fde=frame[fde:fde+4+word(frame, fde)].hex(), fde_offset=fde))
    record, = found
    return record


def extract(directory):
    models = {}
    for fmt in CASES:
        build = directory / fmt
        model, = other.extract(build)
        models[fmt] = dict(model, elf=object_records(build))
    return models


def role(model, field):
    """Two separate compiler symbols drop Content. Distinguish them by their uses."""
    if "bytes" in field:
        return "literal " + bytes.fromhex(field["bytes"]).decode("ascii")
    if field["role"] == DROP:
        refs = model["copies"]
        require(len(refs) == 8 and all(name == DROP for name, _ in refs.values()), "Content copies")
        counts = Counter(i for _, i in refs.values())
        require(sorted(counts.values()) == [2, 6], "two loops and six landing pads")
        return DROP + (" loops" if counts[refs[str(field["offset"])][1]] == 2 else " pads")
    return field["role"]


def direct(image, site):
    call = image.read(site, 5, ".text")
    require(call[0] == 0xe8, "direct call")
    return site + 5 + word(call, 1)


def witnesses(image):
    """Resolve each role outside either candidate. No reads of either measured code range."""
    original = json.loads((OLDER / "records.json").read_bytes())
    old, = original["models"]
    rec, = original["records"]
    body = func(image, OLD_START)
    require(original["target_sha256"] == SHA and rec["start"] == OLD_START and digest(body) == rec["sha256"]
            and readers.match(old, body, OLD_START, image) is not None, "sibling proof")
    refs = {}
    for f in old["fields"]:
        if not ("role" in f or "bytes" in f and bytes.fromhex(f["bytes"]).isascii()):
            continue
        name = role(old, f)
        if "bytes" in f and not bytes.fromhex(f["bytes"]).decode("ascii").isalnum():
            continue
        pos = f["offset"]
        target = OLD_START + pos + 4 + word(body, pos)
        ref = refs.setdefault(name, dict(kind=f["kind"], address=target, witnesses=[]))
        require((ref["kind"], ref["address"]) == (f["kind"], target), "stable witness binding")
        ref["witnesses"].append(OLD_START + pos)
    # The prior name and key refs select a specific pool despite duplicate strings.
    run = b"RegisterAssetRequestSignatureTrackerNameTrailingStopSettings"
    key = b"szDecimalsmarginTableId"
    first = refs["literal RegisterAssetRequest2"]["address"] - len(run)
    last = refs["literal szDecimals"]["address"]
    require(image.read(first, len(run), ".rodata") == run and
            image.read(last, len(key), ".rodata") == key, "adjacent names")
    refs["literal RegisterAssetRequest"] = dict(kind=2, address=first, preceding="RegisterAssetRequest2",
                                                distance=-len(run))
    refs["literal onlyIsolated"] = dict(kind=2, address=last+len(key), following="szDecimals", distance=len(key))
    require(image.fdes[0x46b06a0] == 0x46b0d09 and refs[MARGIN]["address"] == 0x45a8050, "sibling extents")
    jmargin = direct(image, 0x46b0af6)
    require(jmargin == 0x45a5850 and image.fdes[jmargin] - jmargin == 508, "JSON margin call")
    refs["JSON " + MARGIN] = dict(kind=4, address=jmargin, witnesses=[0x46b0af7])
    require(refs[DROP+" loops"]["address"] == 0x3d90d10 and refs[DROP+" pads"]["address"] == 0x46ecd10,
            "Content drop roles")
    return refs


def place(model, fmt, refs):
    """Resolve S+A-P using only the recorded compiler fields and disjoint witnesses."""
    code = bytearray.fromhex(model["body"])
    obj = model["elf"]
    start, end, _, _, _, fixed = CASES[fmt]
    require(model["role"] == ROLE and obj["size"] == len(code) == end-start and
            obj["body_sha256"] == digest(code), "STT_FUNC extent and digest")
    require(len(model["fields"]) == len(obj["rela"]) == 43, "RELA cardinality")
    bindings, previous = [], 0
    symbols = {}
    for f, r in zip(model["fields"], obj["rela"]):
        at = r["offset"]
        require(all(f[k] == r[k] for k in ("offset", "kind", "addend")) and
                r["width"] == 4 and r["addend"] == -4 and r["kind"] in (2, 4, 9), "ELF RELA")
        require(previous <= at <= len(code)-4 and code[at:at+4] == bytes(4), "unplaced disjoint operand")
        previous = at + 4
        name = role(model, f)
        if name == MARGIN and fmt == "json":
            name = "JSON " + name
        key = r["symbol"]
        require(symbols.setdefault(key, name) == name, "one role per symbol")
        ref = refs[name]
        require(ref["kind"] == r["kind"], "witness relocation type")
        dest = ref["address"]
        struct.pack_into("<i", code, at, dest+r["addend"]-start-at)
        bindings.append(name)
    require(len(code)-4*len(bindings) == fixed and len(set(symbols.values())) == len(symbols),
            "fixed byte count and one symbol per role")
    return bytes(code), bindings


def unwind(image, fmt, model):
    """Compare complete CIE/FDE records and all exception bytes."""
    start, end, address, table = CASES[fmt][:4]
    obj = model["elf"]
    frame = bytearray.fromhex(obj["fde"])
    cie = bytearray.fromhex(obj["cie"])
    require(len(frame) == 76 and len(cie) == 32 and word(frame, 0) + 4 == len(frame) and
            word(cie, 0) + 4 == len(cie) and word(frame, 12) == end-start and frame[16] == 4, "FDE lengths")
    require(obj["fde_offset"] + 4 - word(frame, 4) == obj["cie_offset"] and
            not any((word(frame, 8), word(frame, 17), word(cie, 19))), "unplaced frame")
    require(frame[21:].hex() == model["frame"], "CFI program")
    require(image.relative[0x64efa28] == 0x5cad7b0 and 0x5cad7b0 in image.fdes, "personality")
    struct.pack_into("<i", cie, 19, 0x64efa28 - CIE - 19)
    struct.pack_into("<ii", frame, 4, address + 4 - CIE, start - address - 8)
    struct.pack_into("<i", frame, 17, table - address - 17)
    require(image.read(CIE, len(cie), ".eh_frame") == cie and image.read(address, len(frame), ".eh_frame") == frame,
            "placed CIE and FDE")
    lsda = bytes.fromhex(model["lsda"])
    require(len(lsda) == 136 and image.read(table, len(lsda), ".gcc_except_table") == lsda, "whole LSDA")
    return dict(fde=address, cie=CIE, lsda=table, lsda_bytes=len(lsda), frame_sha256=digest(frame),
                cie_sha256=digest(cie), lsda_sha256=digest(lsda))


def routes(image):
    chains = ((0x36a8550, 0x36a8611, 0x467b4a0, 0x467b4bd, 0x46ada30),
              (0x36a77e0, 0x36a78e0, 0x467a2c0, 0x467a2e2, 0x46ae060),
              (0x36a9460, 0x36a9560, 0x467a2c0, 0x467a2e2, 0x46ae060))
    rows = []
    for parent, first, field, second, target in chains:
        require(parent <= first <= image.fdes[parent]-5 and field <= second <= image.fdes[field]-5 and
                direct(image, first) == field and direct(image, second) == target, "Hip3 direct calls")
        rows.append(dict(parent=parent, parent_sha256=digest(func(image, parent)), first=first, field=field,
                         field_sha256=digest(func(image, field)), second=second, target=target))
    return rows


def audit(models, image):
    require(set(models) == set(CASES), "two models")
    refs = witnesses(image)
    records, raw, placed = [], bytearray(), bytearray()
    for fmt, (start, end, _, _, before, outside) in CASES.items():
        m = models[fmt]
        rebuilt, names = place(m, fmt, refs)
        original = bytes.fromhex(m["body"])
        target = func(image, start)
        require(image.fdes[start] == end and rebuilt == target, "complete independently placed FDE")
        before_count = sum(a == b for a, b in zip(original, target))
        require(before_count == before and readers.maps.same(m, target), "raw and outside equality")
        calls = readers.match(m, target, start, image)
        require(calls is not None, "call and data references")
        callees = {}
        for name, f in zip(names, m["fields"]):
            if "role" not in f:
                continue
            binding = refs[name]
            address = binding["address"]
            if binding["kind"] == 9:
                address = image.relative[address]
            require((f["role"], address) in calls, "callee binding")
            sizes = m["callee_sizes"].get(f["role"], [])
            if address in image.fdes:
                code = func(image, address)
            else:
                require(name == "_Unwind_Resume" and address == 0x63f0a50, "PLT entry")
                code = image.read(address, 16, ".plt")
            callees[name] = dict(start=address, size=len(code), sha256=digest(code), compiled_sizes=sizes)
        require(len(callees) == 12 and len(calls) == 34, "12 roles and 34 calls")
        records.append(dict(fmt=fmt, start=start, end=end, offset=len(raw), target_sha256=digest(target),
                            placed_sha256=digest(rebuilt), unplaced_sha256=digest(original), raw_equal=before_count,
                            fixed_equal=outside, bindings=names, callees=callees, unwind=unwind(image, fmt, m)))
        raw.extend(original)
        placed.extend(rebuilt)
    doc = dict(target_sha256=SHA, sibling_proof_sha256=digest((OLDER / "records.json").read_bytes()),
               witnesses=refs, routes=routes(image), models=models, records=records)
    return doc, bytes(raw), bytes(placed)


def candidate(doc, placed=False):
    """Prepare alternatives for review. Neither writes a shared byte registry."""
    path = HERE.relative_to(ROOT).as_posix()
    source = "placed.bin" if placed else "unplaced.bin"
    evidence = path + "/records.json"
    windows = []
    for record in doc["records"]:
        fmt, start, end = record["fmt"], record["start"], record["end"]
        flavor = "JSON" if fmt == "json" else "MessagePack"
        mode = "placed from independent Request2 references" if placed else "unlinked ELF with RELA"
        item = dict(id=f"node115-aw-i3912-register-{start:x}", target="node115", component="action-wire",
                    dependency="vendored-crates", start=start, end=end, target_body_sha256=record["target_sha256"],
                    label=f"Hip3 RegisterAssetRequest into serde Content, {flavor} error ({start:#x})",
                    boundary_basis="Whole #115 .text FDE and Rust STT_FUNC, equal CIE, FDE and LSDA after placement.",
                    source_kind=f"Rust 1.95.0, serde 1.0.229, ThinLTO, {mode}", evidence=evidence,
                    source=dict(path=path+"/"+source, encoding="binary", offset=record["offset"], length=end-start,
                                body_sha256=record["placed_sha256" if placed else "unplaced_sha256"]))
        if not placed:
            item["relocations"] = dict(path=evidence, pointer=["models", fmt, "elf", "rela"])
        windows.append(item)
    return dict(schema_version=1, windows=windows, evidence_sha256={
        path+"/"+p: digest((HERE/p).read_bytes()) for p in (source, "records.json")
    })


def encode(doc):
    return (json.dumps(doc, sort_keys=True, indent=1)+"\n").encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--candidates", action="store_true")
    opts = parser.parse_args()
    if opts.builds:
        models = extract(opts.builds[0])
        for following in opts.builds[1:]:
            require(models == extract(following), "object drift")
    else:
        models = json.loads((HERE / "records.json").read_bytes())["models"]
    result, raw, placed = audit(models, readers.Image())
    files = {"records.json": encode(result), "unplaced.bin": raw, "placed.bin": placed}
    if opts.write:
        require(len({p.resolve() for p in opts.builds}) == 2, "two distinct builds")
        for name, data in files.items():
            (HERE / name).write_bytes(data)
    require(all((HERE/name).read_bytes() == data for name, data in files.items()), "packet drift")
    if opts.candidates:
        for mode, filename in ((False, "candidate-helper.json"), (True, "asset-neighbors-placed.json")):
            (ROOT / "work" / filename).write_bytes(encode(candidate(result, mode)))
    print(HERE.name, SHA, "compiler builds checked", len(opts.builds))
    for r in result["records"]:
        print(f'{r["start"]:#x} {r["fmt"]} {r["end"]-r["start"]} bytes, {r["raw_equal"]} raw, '
              f'{r["fixed_equal"]} outside 43 RELAs, independently placed equal, CIE/FDE/LSDA equal')
        for name, info in sorted(r["callees"].items()):
            if info["compiled_sizes"] and info["size"] not in info["compiled_sizes"]:
                print(f'  helper gap {info["start"]:#x} target {info["size"]} compiled {info["compiled_sizes"]} {name}')


if __name__ == "__main__":
    main()
