"""RE-001 #3906. Compare complete node #115 map membership and deque search."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items/RE-002-node115-elf-json-small-map")
spec = importlib.util.spec_from_file_location("map_model", BASE / "replay.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)
require, digest = model.require, model.digest
WINDOW_PREFIX = "node115-fp-map-member-"
ROOT = 0x3CB1C20
SEARCH = 0x4553090
MEMCMP = 0x64DFB50


def build_delta(records, bodies_sha, census_sha):
    prefix = "research/work-items/" + HERE.name + "/"
    src, doc = prefix + "bodies.bin", prefix + "census.json"
    windows = []
    for i, r in enumerate(records):
        start = r["start"]
        if r.get("stride", 208) != 208:
            raise ValueError("map-member window is 208-byte only")
        label = "Hybrid map membership with 20-byte key"
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            label=f"{label}, 208-byte pair layout ({start:#x})",
            start=start, end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=r["source_offset"],
                        length=r["end"]-start, body_sha256=r["source_body_sha256"]),
            source_kind="Independent Rust map with stand-in payload",
            boundary_basis="Complete #115 FDE and rustc 1.95.0 STT_FUNC, CFI checked",
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, doc: census_sha})


def unwind(f, symbol, image, frame):
    section = f["elf"].get_section_by_name
    offset, = [r["r_offset"] for r in section(".rela.eh_frame").iter_relocations()
               if f["symbols"][r["r_info_sym"]]["st_shndx"] == symbol["st_shndx"]]
    data = section(".eh_frame").data()
    size = struct.unpack_from("<I", data, offset-8)[0] + 4
    src = data[offset-8:offset-8+size]
    dst = image.read(frame["fde"], size, ".eh_frame")
    require(src[16] == 0 and frame["lsda"] is None and src[:4]+src[12:] == dst[:4]+dst[12:], "CFI")
    return dict(frame, cfi=src[17:].hex())


def inspect(path, image, frames):
    objects = model.Objects(path)
    control = list(model.Objects(path / "control").functions())
    functions = list(objects.functions())
    records = []
    bodies = b""
    for role, k, expected in (("member", ROOT, [(48, 9, "memcmp"), (193, 4, "locate")]),
                              ("locate", SEARCH, [(n, 9, "memcmp") for n in (68, 227, 272, 384, 430)])):
        frame = frames[k]
        code = image.read(k, frame["end"]-k, ".text")
        m, = [a for a in functions if a["role"] == role]
        alt, = [a for a in control if a["role"] == role]
        body = bytes.fromhex(m["body"])
        (f, sym), = [(f, s) for f in objects.files for s in f["symbols"] if s["st_size"] == len(body)
                     and s["st_info"]["type"] == "STT_FUNC" and objects.role(f, s) == role]
        require(sym["st_value"] == 0 and objects.data(f, sym["st_shndx"]) == body, "complete symbol")
        fields = m["fields"]
        require([(v["offset"], v["kind"], v["role"]) for v in fields] == expected, "object fields")
        free = set(range(len(body)))
        for field in fields:
            i = field["offset"]
            require(field["addend"] == -4 and set(range(i, i+4)) <= free, "mask")
            free.difference_update(range(i, i+4))
            field["destination"] = hex(MEMCMP if field["role"] == "memcmp" else SEARCH)

        def accepts(candidate):
            return model.same(m, candidate) and all(
                k + i + 4 + struct.unpack_from("<i", candidate, i)[0] ==
                (MEMCMP if kind == 9 else SEARCH) for i, kind, _ in expected)

        require(accepts(code) and not accepts(code[:-1]) and not accepts(code+b"\x00"), "extent")
        require(len(alt["body"]) == len(m["body"]) and not model.same(alt, code), "wrong value size")
        for i in free | {v["offset"] for v in fields}:
            bad = bytearray(code)
            bad[i] ^= 1
            require(not accepts(bad), "bit flip")
        alt_body = bytes.fromhex(alt["body"])
        records.append(dict(start=k, end=frame["end"], symbol=role, source_offset=len(bodies),
                            source_body_sha256=digest(body), target_body_sha256=digest(code),
                            raw_equal=sum(x == y for x, y in zip(body, code)), outside=len(free),
                            relocations=fields, unwind=unwind(f, sym, image, frame),
                            control_sha256=digest(alt_body),
                            control_differences=[i for i in sorted(free) if alt_body[i] != code[i]]))
        bodies += body
    records[0]["helper"] = records.pop()
    return bodies, records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    first, second = args.builds
    require(first.resolve() != second.resolve(), "distinct builds")
    image = model.Image()
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1]
              if f["start"] in (ROOT, SEARCH)}
    caller = 0x38C023E
    require(image.read(caller, 7, ".text") == b"\xe8" + struct.pack("<i", ROOT-caller-5) +
            b"\x84\xc0", "call and test al")
    from elftools.elf.elffile import ELFFile
    with open("artifacts/node/115/hl-node", "rb") as stream:
        elf = ELFFile(stream)
        rel = elf.get_section_by_name(".rela.dyn")
        slot, = [r for r in rel.iter_relocations() if r["r_offset"] == MEMCMP]
        require(slot["r_info_type"] == 6 and slot["r_addend"] == 0 and
                elf.get_section(rel["sh_link"]).get_symbol(slot["r_info_sym"]).name == "memcmp", "import")
    bodies, records = inspect(first, image, frames)
    require(inspect(second, image, frames) == (bodies, records), "build drift")
    doc = dict(target_sha256=model.SHA, caller=hex(caller), records=records)
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", bodies)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, "two builds", digest(bodies))
    for r in (records[0], records[0]["helper"]):
        print(hex(r["start"]), hex(r["end"]), "raw", r["raw_equal"], "/", r["end"]-r["start"],
              "outside fields equal", r["outside"], "control offsets", r["control_differences"])
    print("PASS caller, memcmp, CFI, length, bit flips, bindings and 176-byte control")


if __name__ == "__main__":
    main()
