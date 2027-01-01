"""RE-001 #3906. Compare complete node #115 empty-key JSON readers."""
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
reader = load("RE-001-map-reader-3caa540")
model, digest, require = rows.model, rows.digest, rows.require
WINDOW_PREFIX = "node115-fp-map-void-"
SITES = {
    0x3C98000: ("wide", 72, (0x4035B04, 0x4035E65), 43),
    0x3CB0DD0: ("empty", 0, (0x411E870, 0x411EC0F), 38),
}


def build_delta(records, bodies_sha, census_sha):
    prefix = "research/work-items/" + HERE.name + "/"
    src, doc = prefix + "bodies.bin", prefix + "census.json"
    windows = []
    for i, r in enumerate(records):
        start = r["start"]
        if start in SITES and r.get("stride") != SITES[start][1]:
            raise ValueError('stride mismatch for %#x: %r' % (start, r.get("stride")))
        label = "JSON map reader with uninhabited key model"
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            label=f"{label}, {r['stride']}-byte pair layout ({start:#x})",
            start=start, end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=r["source_offset"],
                        length=r["end"]-start, body_sha256=r["source_body_sha256"]),
            source_kind="Independent Rust SmallMap with stand-in key and value types",
            boundary_basis="Complete #115 FDE and rustc 1.95.0 ThinLTO STT_FUNC, CFI and LSDA checked",
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, doc: census_sha})


def inspect(directory, control, image, frames):
    objects = model.Objects(directory / "objects")
    functions = list(objects.functions())
    bodies, records = b"", []
    for start, (name, stride, calls, count) in SITES.items():
        frame = frames[start]
        code = image.read(start, frame["end"]-start, ".text")
        m, = [m for m in functions if m["role"] == name]
        body = bytes.fromhex(m["body"])
        f, sym = rows.function(objects, body)
        require(sym.name == name and len(code) == sym["st_size"], "complete reader")
        require([m["role"] for m in functions if model.same(m, code)] == [name], "unique match")
        alt, = [a for a in control if a["role"] == name]
        require(not any(model.same(a, code) for a in control), "inhabited key control accepted")
        for pc in calls:
            require(image.read(pc, 5, ".text") == b"\xe8" + struct.pack("<i", start-pc-5), "caller")
        fields = m["fields"]
        edges = model.match(m, code, start, image)
        require(edges and len(fields) == count, "bindings")
        require(("MapVisitor::fmt", 0x36CCE90) in edges, "visitor")
        key_edge = ("MapVisitor::visit_map", 0x3752080) if stride else ("Deserializer::deserialize_enum", 0x430A870)
        require(key_edge in edges, "key path")
        helpers = {}
        for role, dest in edges:
            if dest not in image.fdes or dest in helpers:
                continue
            text = image.read(dest, image.fdes[dest]-dest, ".text")
            candidates = [a for a in functions if a["role"] == role]
            found = [a for a in candidates if model.match(a, text, dest, image) is not None]
            helpers[dest] = dict(role=role, target_size=len(text),
                                 candidate_sizes=sorted({len(a["body"])//2 for a in candidates}),
                                 matched=sorted({digest(bytes.fromhex(a["body"])) for a in found}))
        require(helpers[0x36CCE90]["matched"], "visitor formatter")
        if not stride:
            require(helpers[0x3F479F0]["matched"], "has_next_key")
        # In each reader the sequence and object paths reach the same enum decoder.
        enum_calls = ((0x3752080, 0x39), (0x3F74860, 0x11E)) if stride else (
            (start, 0x251), (0x3F62340, 0x101))
        for caller, offset in enum_calls:
            pc = caller + offset
            require(caller == start or caller in helpers, "reader edge")
            require(pc + 5 <= image.fdes[caller] and image.read(pc, 5, ".text") ==
                    b"\xe8" + struct.pack("<i", 0x430A870-pc-5), "common enum decoder")
        free = set(range(len(code)))

        def references(candidate):
            return [start + field["offset"] + 4 + struct.unpack_from("<i", candidate, field["offset"])[0]
                    for field in fields]

        expected = references(code)

        def accepts(candidate):
            return model.same(m, candidate) and references(candidate) == expected and (
                model.match(m, candidate, start, image) == edges)

        for field, dest in zip(fields, expected):
            off = field["offset"]
            require(field["kind"] in (2, 4, 9) and field["addend"] == -4 and
                    set(range(off, off+4)) <= free, "field")
            free.difference_update(range(off, off+4))
            field["destination"] = hex(dest)
            if field["kind"] == model.GOTPCREL:
                field["via_got"] = hex(image.relative[dest])
            if "vtable" in field:
                require(dest not in image.moved and image.read(dest, 8) == bytes(8), "visitor drop")
            if "location" in field:
                field["location"] = reader.locations(objects, f, sym, field, image, dest)
            bad = bytearray(code)
            bad[off] ^= 1
            require(not accepts(bad), "relocation shift")
        require(accepts(code) and not accepts(code[:-1]) and not accepts(code+b"\xcc"), "extent")
        for off in free:
            bad = bytearray(code)
            bad[off] ^= 1
            require(not accepts(bad), "unmasked mutation")
        records.append(dict(start=start, end=frame["end"], stride=stride, symbol=name,
                            callers=list(map(hex, calls)), source_offset=len(bodies),
                            enum_call_sites=[hex(c+off) for c, off in enum_calls],
                            source_body_sha256=digest(body), target_body_sha256=digest(code),
                            raw_equal=sum(x == y for x, y in zip(code, body)), outside=len(free),
                            control_size=len(alt["body"])//2, control_sha256=digest(bytes.fromhex(alt["body"])),
                            unwind=rows.unwind(f, sym, image, frame), relocations=fields,
                            helpers={hex(k): v for k, v in sorted(helpers.items())}))
        bodies += body
    return bodies, records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=3, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(len({d.resolve() for d in args.builds}) == 3, "distinct builds")
    image = model.Image()
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1] if f["start"] in SITES}
    first, second, negative = args.builds
    control = list(model.Objects(negative / "objects").functions())
    body, results = inspect(first, control, image, frames)
    require(inspect(second, control, image, frames) == (body, results), "build drift")
    doc = dict(target_sha256=model.SHA, records=results)
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, "two builds", digest(body))
    for r in results:
        print(hex(r["start"]), hex(r["end"]), "raw", r["raw_equal"], "/", r["end"]-r["start"],
              "outside fields equal", r["outside"], "LSDA bytes", len(r["unwind"]["lsda_bytes"])//2,
              "u16 control length", r["control_size"])
        print("uncredited helper matches by role", [k for k, v in r["helpers"].items() if v["matched"]])
    print("PASS 4 callers, CFI, LSDA, extents, all unmasked flips and",
          sum(len(r["relocations"]) for r in results), "shifted fields")


if __name__ == "__main__":
    main()
