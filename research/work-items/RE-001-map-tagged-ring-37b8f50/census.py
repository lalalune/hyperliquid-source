"""RE-001 #3906. Compare complete node #115 MessagePack byte sequence visitor."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-001-map-evm-state-378eb40"
spec = importlib.util.spec_from_file_location("visitor", BASE / "census.py")
prior = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prior)
model, unwind, location = prior.model, prior.unwind, prior.location
require, digest = model.require, model.digest
WINDOW_PREFIX = "node115-fp-map-tagged-ring-"
MALLOC, FAIL, FREE, DUP, ERROR, RESUME = (prior.MALLOC, prior.FAIL, prior.FREE, prior.DUP,
                                          prior.ERROR, prior.RESUME)
GROW = (9, "RawVec::grow_one", 0x64e6988)
BUILD = (4, "L1Map::from_unique_rows", 0x3cb81c0)
PANIC = (9, "panic_in_cleanup", 0x64df4c0)
GOT = {**prior.GOT, 0x64e6988: 0x43bc2f0, 0x64df4c0: 0x1680cab}
SITES = {
    0x37b8f50: (0x31e31c0, 0x31e36b8, "Copied", [
        MALLOC, FAIL, (4, "::visit_u8", 0x3807510), GROW, BUILD, (4, "Vec::drop", 0x3da7270),
        FREE, DUP, ERROR, (2, "Location", 0x6473f88), (9, "panic_const_add_overflow", 0x64df520),
        FREE, RESUME, (4, "drop pair", 0x36d76f0), (4, "drop Vec<pair>", 0x36d8f30),
        RESUME, PANIC, PANIC]),
}


def build_delta(records, bodies_sha, census_sha):
    _seen=set()
    prefix = "research/work-items/" + HERE.name + "/"
    src, doc = prefix + "bodies.bin", prefix + "census.json"
    windows = []
    for i, r in enumerate(records):
        start = r["start"]
        if start in _seen:
            raise ValueError('duplicate record start: %#x' % start)
        _seen.add(start)
        label = "L1Map sequence visitor for tagged key and nested ring/tree, " + SITES[start][2]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            label=f"{label}, {r['stride']}-byte pair layout ({start:#x})",
            start=start, end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=r["source_offset"],
                        length=r["end"]-start, body_sha256=r["source_body_sha256"]),
            source_kind="Independent Rust P06 L1Map visitor with tagged key and nested map layout models",
            boundary_basis="Complete #115 FDE and rustc 1.95.0 ThinLTO STT_FUNC, CFI and LSDA checked",
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, doc: census_sha})


def compare(objects, image, frame, source_offset):
    start = frame["start"]
    caller, pc, reader, expected = SITES[start]
    code = image.read(start, frame["end"]-start, ".text")
    require(caller <= pc <= image.fdes[caller]-5 and
            image.read(pc, 5) == b"\xe8"+struct.pack("<i", start-pc-5), "caller")
    (f, sym), = [(f, s) for f in objects.files for s in f["symbols"]
                 if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] and
                 "Rows<p06rows::Key, p06rows::Value>" in objects.names[s.name]
                 and "::visit_seq::<" in objects.names[s.name] and reader in objects.names[s.name]]
    section = sym["st_shndx"]
    body = objects.data(f, section)
    require(sym["st_value"] == 0 and len(body) == sym["st_size"] == len(code), "extent")
    free = set(range(len(body)))
    fields, helpers = [], []
    for (off, r), (kind, role, dest) in zip(sorted(f["relocs"][section].items()), expected, strict=True):
        require(r["r_addend"] == -4 and kind == r["r_info_type"]
                and set(range(off,off+4)) <= free, "mask")
        free.difference_update(range(off,off+4))
        ref = f["symbols"][r["r_info_sym"]]
        field = dict(offset=off, kind=kind, addend=-4, role=role, destination=hex(dest))
        if kind == 2:
            if role == "Location":
                field["location"] = location(objects, f, ref, dest, image)
            else:
                data = bytes.fromhex(objects.constant(f, ref, -4, section)["bytes"])
                require(data == image.read(dest, len(data), ".rodata") == b"duplicate key", "literal")
        else:
            require(objects.role(f, ref) == role, "call role")
            if kind == 9:
                require(image.relative[dest] == GOT[dest], "GOT")
                field["via_got"] = hex(GOT[dest])
            if (kind, role, dest) not in (MALLOC, FAIL, FREE, RESUME, PANIC) and role != "panic_const_add_overflow":
                if role == "L1Map::from_unique_rows":
                    unit, symbol = (objects.globals[ref.name] if ref["st_shndx"] == "SHN_UNDEF"
                                    else (f, ref))
                    sec = symbol["st_shndx"]
                    fn, = [s for s in unit["symbols"] if s["st_shndx"] == sec and
                           s["st_info"]["type"] == "STT_FUNC" and s["st_size"]]
                    src = objects.data(unit, sec)
                    dst = image.read(dest, image.fdes[dest]-dest, ".text")
                    require(fn["st_value"] == 0 and fn["st_size"] == len(src) == 477
                            and len(dst) == 478, "constructor discrepancy")
                    helpers.append(dict(start=dest, symbol=objects.names[fn.name],
                                        source_length=len(src), target_length=len(dst),
                                        source_sha256=digest(src), target_sha256=digest(dst)))
                else:
                    helpers.append(prior.helper(objects, f, ref, GOT.get(dest, dest), image))
        fields.append(field)

    def accepts(data):
        return model.same(dict(body=body.hex(), fields=fields), data) and all(
            start + f["offset"] + 4 + struct.unpack_from("<i", data, f["offset"])[0]
            == int(f["destination"], 16) for f in fields)

    require(accepts(code), "visitor")
    require(not accepts(code[:-1]) and not accepts(code+b"\x00"), "extent control")
    for i in range(len(body)):
        bad = bytearray(code)
        bad[i] ^= 1
        require(not accepts(bad), "mutation")
    # Both destruction paths descend to the same tree walker.
    for addr in (0x3da7270, 0x36d76f0):
        record, = [h for h in helpers if h["start"] == addr]
        require(any(f["destination"] == "0x3904b80" for f in record["fields"]), "shared walker")
    (unit, fn), = [(f,s) for f in objects.files for s in f["symbols"]
                   if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]
                   and "IntoIter<[u8; 20: usize], [u64; 3: usize]>>::dying_next" in objects.names[s.name]]
    src = objects.data(unit, fn["st_shndx"])
    addr = 0x3904b80
    dst = image.read(addr, image.fdes[addr]-addr, ".text")
    require(fn["st_size"] == len(src) == 671 and len(dst) == 938, "walker discrepancy")
    helpers.append(dict(start=addr, symbol=objects.names[fn.name], source_length=len(src),
                        target_length=len(dst), source_sha256=digest(src), target_sha256=digest(dst)))
    return body, dict(start=start, end=frame["end"], stride=72, caller=hex(pc),
                      symbol=objects.names[sym.name], source_offset=source_offset,
                      source_body_sha256=digest(body), target_body_sha256=digest(code),
                      raw_equal=sum(x == y for x, y in zip(body, code)), outside=len(free),
                      unwind=unwind(f, sym, image, frame), relocations=fields, helpers=helpers)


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
            print(hex(h["start"]), h["source_length"], "/", h["target_length"],
                  "outside equal", h.get("outside", "extent mismatch"))
    print("PASS callers, destinations, literal, CFI, LSDA, extent, all unmasked flips, 18 relocation fields, mutations at every operand byte")


if __name__ == "__main__":
    main()
