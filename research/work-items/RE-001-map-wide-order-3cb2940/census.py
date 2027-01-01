"""RE-001 #3906. Compare complete node #115 map constructors."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent


def load(packet):
    path = Path("research/work-items") / packet / "census.py"
    spec = importlib.util.spec_from_file_location("helpers", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rows = load("RE-001-map-row-variants-3cbae00")
model, digest, require = rows.model, rows.digest, rows.require
WINDOW_PREFIX = "node115-fp-map-wide-order-"
# Row size, five callers, collect, shrink, insertion, long sort slot and resolved VA.
SITES = {
    0x3CB2940: (104, [0x3752370, 0x375F5E8, 0x3786F5E, 0x37A0727, 0x37B1D8E],
                0x3888DC0, 0x4564320, 0x4362B10, 0x64E85E8, 0x36E6C90),
    0x3CBB8D0: (136, [0x372446B, 0x372F161, 0x3768678, 0x37851C1, 0x37952F0],
                0x387E560, 0x4569410, 0x43629A0, 0x64E8568, 0x36E3880),
}


def build_delta(records, bodies_sha, census_sha):
    prefix = "research/work-items/" + HERE.name + "/"
    src, doc = prefix + "bodies.bin", prefix + "census.json"
    windows = []
    for i, r in enumerate(records):
        start = r["start"]
        label = "L1Map constructor with 64-byte key model"
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            label=f"{label}, {r['stride']}-byte pair layout ({start:#x})",
            start=start, end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=r["source_offset"],
                        length=r["end"]-start, body_sha256=r["source_body_sha256"]),
            source_kind="Independent Rust SmallMap layout model with stand-in long sort",
            boundary_basis="Complete #115 FDE and rustc 1.95.0 ThinLTO STT_FUNC, CFI and LSDA checked",
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    ids = [w['id'] for w in windows]
    if len(set(ids)) != len(ids):
        raise ValueError('duplicate window id')
    return dict(windows=windows, evidence_sha256={src: bodies_sha, doc: census_sha})


def function(objects, key, value=""):
    prefix = "small_map::build::build::<" + key + ", " + value
    result, = [(f, s) for f in objects.files for s in f["symbols"]
               if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] > 0
               and objects.names[s.name].startswith(prefix)]
    return result


def builder_model(objects, f, sym):
    section = sym["st_shndx"]
    body = objects.data(f, section)
    require(sym["st_value"] == 0 and sym["st_size"] == len(body), "constructor extent")
    fields = []
    for off, r in sorted(f["relocs"][section].items()):
        ref = f["symbols"][r["r_info_sym"]]
        fields.append(dict(offset=off, kind=r["r_info_type"], addend=r["r_addend"],
                           role=objects.role(f, ref)))
    return dict(body=body.hex(), fields=fields)


def check_calls(objects, f, sym, fields, expected, image):
    # Follow the particular call relocation, not a body search.
    results = []
    for field, (role, address) in zip(fields, expected, strict=True):
        if role in ("sdallocx", "_Unwind_Resume", "panic_in_cleanup"):
            continue
        edge = f["relocs"][sym["st_shndx"]][field["offset"]]
        ref = f["symbols"][edge["r_info_sym"]]
        name = objects.name(f, ref)
        if ref["st_shndx"] == "SHN_UNDEF":
            unit, callee = objects.globals[name]
        else:
            unit = f
            callee, = [t for t in f["symbols"] if t.name == name and t["st_size"]]
        section = callee["st_shndx"]
        body = objects.data(unit, section)
        require(callee["st_info"]["type"] == "STT_FUNC" and callee["st_value"] == 0
                and len(body) == callee["st_size"], "callee extent")
        code = image.read(address, image.fdes[address]-address, ".text")
        result = dict(role=role, address=hex(address), end=hex(image.fdes[address]),
                      symbol=objects.names[name], source_length=len(body), source_sha256=digest(body),
                      target_length=len(code), target_sha256=digest(code))
        if role in ("insert_tail", "drop Vec<pair>", "drop VecDeque"):
            candidate = builder_model(objects, unit, callee)
            require(model.same(candidate, code), "uncredited callee")
            refs = candidate["fields"]
            for r in refs:
                off = r["offset"]
                dest = address + off + 4 + struct.unpack_from("<i", code, off)[0]
                require(r["addend"] == -4 and r["kind"] in (4, 9), "helper field")
                r["destination"] = hex(dest)
                if role == "insert_tail":
                    require(r["kind"] == 9 and {0x64DFB50: "memcmp", 0x64DF508: "memcpy"}[dest]
                            == r["role"], "dynamic call")
                elif r["kind"] == 9:
                    r["via_got"] = hex(image.relative[dest])
            if role == "insert_tail":
                require([r["role"] for r in refs] == (["memcmp"] if len(code)==497 else
                        ["memcmp", "memcpy"]) * 2, "short sort imports")
                for off in (0, len(code)-1):
                    bad = bytearray(code)
                    bad[off] ^= 1
                    require(not model.same(candidate, bad), "bad helper accepted")
            result.update(raw_equal=sum(x == y for x, y in zip(code, body)),
                          outside=len(code)-4*len(refs), relocations=refs)
        else:
            require(len(body) != len(code), "unreviewed helper")
        results.append(result)
    return results


def compare(objects, image, frame, source_offset):
    start = frame["start"]
    stride, calls, tree, shrink, insert, slot, sort = SITES[start]
    code = image.read(start, frame["end"]-start, ".text")
    for pc in calls:
        require(image.read(pc, 5, ".text") == b"\xe8" + struct.pack("<i", start-pc-5), "caller")
    f, sym = function(objects, "pairs::Wide", "[u64;" if stride == 104 else "([u64;")
    name = objects.names[sym.name]
    builder = builder_model(objects, f, sym)
    body = bytes.fromhex(builder["body"])
    fields = builder["fields"]
    dealloc = ("sdallocx", 0x635DE30)
    cleanup = ("panic_in_cleanup", 0x1680CAB)
    resume = ("_Unwind_Resume", 0x63F0A50)
    common = [("VecDeque::shrink_to", shrink), ("insert_tail", insert)]
    collect = ("BTreeMap::from_iter", tree)
    long_sort = ("order_large", sort)
    if stride == 104:
        expected = common + [dealloc, collect, long_sort, resume, dealloc, resume]
    else:
        expected = common + [("Vec::drop", 0x3DA55B0), dealloc, collect, long_sort,
                             ("drop Vec<pair>", 0x3D037B0), cleanup, dealloc, resume,
                             ("drop VecDeque", 0x3D05C70), resume, cleanup]
    slots = {dealloc: 0x64DF4A0, cleanup: 0x64DF4C0, long_sort: slot}
    destinations = [slots.get(edge, edge[1]) for edge in expected]
    require([r["kind"] for r in fields] == [9 if edge in slots else 4 for edge in expected], "kind")
    for r in fields:
        off = r["offset"]
        require(code[off-2:off] == b"\xff\x15" if r["kind"] == 9 else code[off-1] == 0xe8, "call")

    def resolve(candidate):
        return [start + field["offset"] + 4 + struct.unpack_from("<i", candidate, field["offset"])[0]
                for field in fields]

    def accepts(candidate):
        return model.match(builder, candidate, start, image) == expected and resolve(candidate) == destinations

    require(accepts(code), "call destinations")
    free = set(range(len(code)))
    for field, dest in zip(fields, destinations):
        off = field["offset"]
        require(field["addend"] == -4 and set(range(off, off+4)) <= free, "mask")
        free.difference_update(range(off, off+4))
        field["destination"] = hex(dest)
        if field["kind"] == model.GOTPCREL:
            field["via_got"] = hex(image.relative[dest])
        shifted = bytearray(code)
        shifted[off] ^= 1
        require(not accepts(shifted), "shifted destination")
    for off in free:
        bad = bytearray(code)
        bad[off] ^= 1
        require(not accepts(bad), "unmasked mutation")
    require(not accepts(code[:-1]) and not accepts(code+b"\xcc"), "extent")
    callees = check_calls(objects, f, sym, fields, expected, image)
    return body, dict(start=start, helpers=callees, end=frame["end"], stride=stride,
                      callers=list(map(hex, calls)), symbol=name,
                      source_offset=source_offset, source_body_sha256=digest(body),
                      target_body_sha256=digest(code), raw_equal=sum(x == y for x, y in zip(code, body)),
                      outside=len(free), unwind=rows.unwind(f, sym, image, frame),
                      relocations=fields)


def inspect(directory, image, frames):
    objects = model.Objects(directory / "objects")
    bodies, records = b"", []
    for start in SITES:
        body, row = compare(objects, image, frames[start], len(bodies))
        bodies += body
        records.append(row)
    return bodies, records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(len({d.resolve() for d in args.builds}) == 2, "distinct builds")
    image = model.Image()
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1] if f["start"] in SITES}
    body, rows = inspect(args.builds[0], image, frames)
    require(inspect(args.builds[1], image, frames) == (body, rows), "build drift")
    with Path("artifacts/node/115/hl-node").open("rb") as binary:
        elf = model.ELFFile(binary)
        dyn = elf.get_section_by_name(".rela.dyn")
        imports = {e["r_offset"]: elf.get_section(dyn["sh_link"]).get_symbol(e["r_info_sym"]).name
                   for e in dyn.iter_relocations() if e["r_info_type"] == 6 and e["r_addend"] == 0}
        require(imports[0x64DFB50] == "memcmp" and imports[0x64DF508] == "memcpy", "GLOB_DAT")
    doc = dict(target_sha256=model.SHA, records=rows)
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, "two builds", digest(body))
    for r in rows:
        print(hex(r["start"]), hex(r["end"]), "raw", r["raw_equal"], "/", r["end"]-r["start"],
              "outside fields equal", r["outside"], "LSDA bytes", len(r["unwind"]["lsda_bytes"])//2)
        for h in r["helpers"]:
            print("uncredited", h["role"], h["address"], h["source_length"], "vs", h["target_length"],
                  "outside equal", h.get("outside", "extent mismatch"))
    print("PASS 10 caller checks, CFI, LSDA, short and long extents, all unmasked flips and",
          sum(len(r["relocations"]) for r in rows), "shifted fields")


if __name__ == "__main__":
    main()
