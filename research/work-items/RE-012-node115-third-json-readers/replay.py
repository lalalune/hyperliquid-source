"""RE-012 #3927. Match JSON readers of the third reader crate of #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "json_struct_readers", HERE.parent / "RE-002-node115-elf-json-struct-readers/replay.py")
readers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(readers)
require, digest, SHA = readers.require, readers.digest, readers.SHA

JSON = "<&mut Deserializer<StrRead> as Deserializer>::"
STRUCT = JSON + "deserialize_struct::<<%s as Deserialize>::__Visitor>"
FROM = "from_trait::<StrRead, %s>"
SET = JSON + "deserialize_seq::<<BTreeSet<_> as Deserialize>::SeqVisitor<Ipv4Addr>>"
PLACES = [(0x1d73960, "small", FROM % "Option<MultiSigSigners>"),
          (0x5257e30, "gossip", FROM % "GossipConfigInner"),
          (0x5258e50, "small", FROM % "Option<MultiSigSigners>"),
          (0x525e6a0, "gossip", SET),
          (0x5261d90, "gossip", STRUCT % "GossipConfigInner"),
          (0x5265790, "small", STRUCT % "HeartbeatJailingConfig")]
NAMING = "<<%s as Deserialize>::__Visitor as Expected>::fmt"
TITLES = {NAMING % t: "struct " + t for t in ("GossipConfigInner", "HeartbeatJailingConfig")}
# Registered by other packets. They are compared here because they state the types of the fields.
HELPERS = [("gossip", NAMING % "GossipConfigInner"), ("small", NAMING % "HeartbeatJailingConfig"),
           ("gossip", "<Chain as Deserialize>::deserialize::<&mut Deserializer<StrRead>>"),
           ("gossip", "<VariantAccess<StrRead> as EnumAccess>::variant_seed::<PhantomData<<Chain as Deserialize>::__Field>>"),
           ("gossip", "<UnitVariantAccess<StrRead> as EnumAccess>::variant_seed::<PhantomData<<Chain as Deserialize>::__Field>>"),
           ("gossip", "<<Chain as Deserialize>::__FieldVisitor as Visitor>::visit_str::<Error>"),
           ("gossip", JSON + "deserialize_seq::<<Vec<_> as Deserialize>::VecVisitor<RootNodeIp>>"),
           ("gossip", "<Option<usize> as Deserialize>::deserialize::<&mut Deserializer<StrRead>>"),
           ("gossip", JSON + "deserialize_str::<FromStrVisitor<Ipv4Addr>>"),
           ("gossip", JSON + "deserialize_bool::<BoolVisitor>"),
           ("small", JSON + "deserialize_f64::<<f64 as Deserialize>::PrimitiveVisitor>")]


def tables(objects, role):
    """The exception table and the frame record of a function."""
    (f, s), = [(f, s) for f in objects.files for s in f["symbols"]
               if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF" and objects.role(f, s) == role]
    elf, section = f["elf"], s["st_shndx"]
    lsda, frames = elf.get_section_index(".gcc_except_table." + s.name), elf.get_section_index(".eh_frame")
    at = {}
    for offset, r in f["relocs"][frames].items():
        n = f["symbols"][r["r_info_sym"]]["st_shndx"]
        if n in (section, lsda):
            at[n] = offset
    data, start = objects.data(f, frames), at[section] - 8
    size = 4 + struct.unpack_from("<I", data, start)[0]
    require(at[lsda] == start + 17, "place of the exception table pointer")
    return dict(lsda=objects.data(f, lsda).hex(), frame=data[start+17+4:start+size].hex())


def extract(directory):
    out, seen = [], set()
    for kind in ("gossip", "small"):
        objects = readers.Objects(directory / kind / "objects")
        rows = [dict(m, kind=kind) for m in objects.functions()]
        for wanted, full in ([p[1:] for p in PLACES], True), (HELPERS, False):
            for k, role in wanted:
                if k == kind and role not in seen:
                    seen.add(role)
                    m, = [m for m in rows if m["role"] == role]
                    out.append(dict(m, **tables(objects, role)) if full else m)
    require(not any("unread" in f for m in out for f in m["fields"]), "every constant is read")
    return sorted(out, key=lambda m: m["role"])


def target_tables(image, start):
    """The exception table and the frame record of a function of #115."""
    section = next(s for s in image.sections if s["name"] == ".eh_frame")
    data, base = image.read(section["address"], section["size"], ".eh_frame"), section["address"]
    at = 0
    while at < len(data):
        size, = struct.unpack_from("<I", data, at)
        if size == 0:
            break
        if struct.unpack_from("<I", data, at + 4)[0] and \
                base + at + 8 + struct.unpack_from("<i", data, at + 8)[0] == start:
            lsda = base + at + 17 + struct.unpack_from("<i", data, at + 17)[0]
            return lsda, data[at+21:at+4+size].hex()
        at += 4 + size
    raise ValueError("no frame record")


def replay(models, image=None):
    image, by_role = image or readers.Image(), {m["role"]: m for m in models}
    require(len(by_role) == len(models), "one model for each function")
    records, callee = [], {}
    for start, kind, role in PLACES:
        m = by_role[role]
        size = len(m["body"])//2
        require(m["kind"] == kind and image.fdes[start] - start == size, "extent")
        code = image.read(start, size, ".text")
        edges = readers.match(m, code, start, image)
        require(edges is not None, f"match of {start:#x}")
        for name, dest in edges:
            callee.setdefault((readers.crate(start), name), set()).add(dest)
        lsda, frame = target_tables(image, start)
        table = bytes.fromhex(m["lsda"])
        require(image.read(lsda, len(table), ".gcc_except_table") == table, "exception table")
        require(frame == m["frame"], "frame record")
        fixed = {f["offset"]+j for f in m["fields"] for j in range(4)}
        records.append(dict(start=start, end=start+size, sha256=digest(code), model=models.index(m), lsda=lsda,
                            raw_equal=sum(a == b for a, b in zip(code, bytes.fromhex(m["body"]))),
                            outside=size-len(fixed)))
    for _, role in HELPERS:
        dest, = callee["third", role]
        edges = readers.match(by_role[role], image.read(dest, image.fdes[dest]-dest, ".text"), dest, image)
        require(edges is not None, f"match of {role}")
        for name, to in edges:
            callee.setdefault(("third", name), set()).add(to)
    for role, title in TITLES.items():
        require(readers.text_of(by_role[role]) == title, "name of the struct")
    require(all(len(v) == 1 for v in callee.values()), "one place for each callee")
    for start, _, role in PLACES:
        require(callee.get((readers.crate(start), role), {start}) == {start}, "calls between the readers")
    calls = [dict(crate=k, role=r, target=v.pop()) for (k, r), v in sorted(callee.items())]
    return dict(target_sha256=SHA, models=models, records=records, calls=calls)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
    if args.builds:
        compiled = extract(args.builds[0])
        for build in args.builds[1:]:
            require(extract(build) == compiled, "object drift")
    else:
        compiled = json.loads(records.read_bytes())["models"]
    proof = replay(compiled)
    image = b"".join(bytes.fromhex(m["body"]) for m in proof["models"])
    if args.write:
        require(len({b.resolve() for b in args.builds}) == 2, "two builds required")
        records.write_text(json.dumps(proof, indent=1) + "\n", encoding="utf-8")
        bodies.write_bytes(image)
    require(json.loads(records.read_bytes()) == proof and bodies.read_bytes() == image, "packet drift")
    print(HERE.name, SHA, "builds", len(args.builds))
    for r in proof["records"]:
        print(f"{r['start']:#x} {r['end']-r['start']} bytes, {r['raw_equal']} equal before placement, "
              f"{r['outside']} outside relocations, all equal; LSDA and CFI equal")
    print("callees with one place", len(proof["calls"]))
    print("field readers", " ".join(f"{c['target']:#x}" for c in proof["calls"]
                                    if c["crate"] == "third" and c["role"] in dict(map(reversed, HELPERS))))


if __name__ == "__main__":
    main()
