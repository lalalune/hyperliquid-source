"""RE-002 #3929. Resolve child constructors through RELRO descriptor pairs."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import argparse
import json
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records, sections

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ALLOC = 0x6355830
ERROR = 0x141e264
SYMBOLS = ["malloc", "_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error"]


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(b):
    return sha256(b).hexdigest()


def extract(directory):
    found = {}
    for path in directory.glob("nodes.nodes*.o"):
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            symbols = elf.get_section_by_name(".symtab")
            for sym in symbols.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not sym.name.startswith("_ZN5nodes8children"):
                    continue
                section = elf.get_section(sym["st_shndx"])
                body = section.data()
                require(sym["st_value"] == 0 and sym["st_size"] == len(body), "STT_FUNC size")
                size, = struct.unpack_from("<I", body, 5)
                count, rem = divmod(size, 24)
                require(not rem and count not in found, "allocation size")
                rel = elf.get_section_by_name(".rela" + section.name)
                fields = [[r["r_offset"], r["r_info_type"], r["r_addend"],
                           symbols.get_symbol(r["r_info_sym"]).name] for r in rel.iter_relocations()]
                found[count] = dict(count=count, symbol=sym.name, body=body.hex(), fields=fields)
    require(set(found) == set(range(1, 17)), "constructor population")
    return [found[n] for n in sorted(found)]


def link(obj, start, slots):
    code = bytearray.fromhex(obj["body"])
    require(obj["fields"] == [[11, 9, -4, SYMBOLS[0]], [len(code)-4, 9, -4, SYMBOLS[1]]],
            "allocator relocations")
    for (p, _, addend, name), slot in zip(obj["fields"], slots, strict=True):
        require(code[p-2:p+4] == b"\xff\x15" + bytes(4), "GOT call")
        struct.pack_into("<i", code, p, slot + addend - (start+p))
    return bytes(code)


def descriptor(buf, offset, base, rel, moved, fdes):
    p = base + offset
    require(0 <= offset <= len(buf)-40, "descriptor range")
    drop, size, align, visit, create = struct.unpack_from("<5Q", buf, offset)
    require(drop == visit == create == 0 and not {p+8, p+16} & moved, "descriptor words")
    require(size < 2**30 and 0 < align <= 4096 and not (align & (align-1))
            and size % align == 0, "descriptor layout")
    require(p not in moved or rel.get(p) in fdes, "drop pointer")
    require(rel.get(p+24) in fdes and rel.get(p+32) in fdes, "method pair")
    return [p, rel.get(p, 0), size, align, rel[p+24]]


def replay(objects):
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "artifact digest")
    s = {sec["name"]: sec for sec in sections(data)}

    def part(name):
        sec = s[name]
        return data[sec["offset"]:sec["offset"]+sec["size"]]

    text = part(".text")
    base = s[".text"]["address"]
    fdes = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
    rel, moved = {}, set()
    for p, k, v in struct.iter_unpack("<QQq", part(".rela.dyn")):
        moved.add(p)
        if k == 8:
            rel[p] = v
    got = s[".got"]
    slots = []
    for dest in (ALLOC, ERROR):
        slot, = [p for p, target in rel.items() if target == dest
                 and got["address"] <= p < got["address"] + got["size"]]
        slots.append(slot)
    # Independent consumer, a 24-byte destination advances only after the visitor.
    require(fdes[0x457ccb0] > 0x457cd87, "worker FDE")
    for pc, expected in [(0x457cce0, "48bd0100000000000080"), (0x457cd16, "498d4c2418"),
                         (0x457cd76, "49392c24"), (0x457cd84, "41ff5620"),
                         (0x457cd5e, "41ff5618")]:
        b = bytes.fromhex(expected)
        require(text[pc-base:pc-base+len(b)] == b, f"worker {pc:#x}")
    by_size = {len(bytes.fromhex(o["body"])): o for o in objects}
    require(len(by_size) == 16, "distinct sizes")
    headers = defaultdict(list)
    buf = part(".data.rel.ro")
    low = s[".data.rel.ro"]["address"]
    for p, v in sorted(rel.items()):
        if low <= p < low+len(buf):
            headers[v].append(p-32)
    rows, output, excluded = [], b"", []
    trials = Counter()
    for a, end in sorted(fdes.items()):
        n = end-a
        if n not in by_size:
            continue
        obj = by_size[n]
        count = obj["count"]
        trials[str(count)] += 1
        linked = link(obj, a, slots)
        target = text[a-base:end-base]
        if target != linked:
            continue
        if not headers[a]:
            excluded.append(a)
            continue
        descs = [descriptor(buf, p-low, low, rel, moved, fdes) for p in headers[a]]
        before = sum(x == y for x, y in zip(target, bytes.fromhex(obj["body"])))
        rows.append(dict(start=a, end=end, count=count, offset=len(output),
                         sha256=digest(linked), before=before, descriptors=descs))
        output += linked
    require(any(r["start"] == 0x46f4510 and r["count"] == 2 and
                any(d[-1] == 0x46f4560 for d in r["descriptors"]) for r in rows),
            "paired capture anchor")
    visitors = [(r["count"], d) for r in rows for d in r["descriptors"]
                if fdes[d[4]] - d[4] == 951]
    require(len(visitors) == 130 and len({d[4] for _, d in visitors}) == 126
            and all((count, d[2], d[3]) == (3, 32, 8) for count, d in visitors),
            "951-byte visitor group")
    return dict(target_sha256=SHA, objects=objects, got=slots, trials=trials,
                excluded=excluded, records=rows), output


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    records = HERE / "records.json"
    image = HERE / "linked.bin"
    if args.builds:
        objects = extract(args.builds[0])
        for build in args.builds[1:]:
            require(extract(build) == objects, "object drift")
    else:
        objects = json.loads(records.read_bytes())["objects"]
    proof, code = replay(objects)
    if args.write:
        require(len(args.builds) == 2 and args.builds[0].resolve() != args.builds[1].resolve(),
                "two builds required")
        records.write_text(json.dumps(proof, separators=(",", ":")) + "\n", encoding="utf-8")
        image.write_bytes(code)
    require(json.loads(records.read_bytes()) == proof and image.read_bytes() == code, "packet drift")
    rows = proof["records"]
    descs = [d for r in rows for d in r["descriptors"]]
    print(HERE.name, SHA, "builds", len(args.builds))
    print("trials", sum(proof["trials"].values()), "excluded", len(proof["excluded"]))
    print("matches", len(rows), "before", sum(r["before"] for r in rows), "linked", len(code))
    print("descriptors", len(descs), "with drop", sum(bool(d[1]) for d in descs))
    print("counts", sorted(Counter(r["count"] for r in rows).items()))
