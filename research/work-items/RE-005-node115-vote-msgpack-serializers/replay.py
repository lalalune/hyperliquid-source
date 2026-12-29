"""RE-005 #3912. Match the MessagePack and JSON serializers of the two vote actions of #115."""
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

NAMED, OWNED = "<&mut FallibleWriter>", "<Vec<u8>, StructMapConfig<DefaultConfig>>"
ACTION = "<%s as Serialize>::serialize::<TaggedSerializer<&mut Serializer%s>>"
COMPACT, PRETTY = "<&mut Vec<u8>>", "<&mut Vec<u8>, PrettyFormatter>"
GLOBAL, VALIDATOR = "VoteGlobalAction", "ValidatorL1VoteAction"
ENTRY = "<MaybeUnknownLengthCompound<&mut FallibleWriter, DefaultConfig> as SerializeMap>::serialize_entry::<str, %s>"
# Address, build, function.
JSON = "<&mut Serializer%s>" % PRETTY
PLACES = [(0x262a280, "json", "<TaggedSerializer<&mut Serializer%s> as Serializer>::serialize_newtype_variant::<Title>" % COMPACT),
          (0x41b3f80, "third", ENTRY % "Hip3CrossMarginTradingMode"),
          (0x41b4950, "third", ENTRY % "Option<Text>"),
          (0x41b7fb0, "third", ENTRY % "Option<Window>"),
          (0x41b8e90, "third", ENTRY % "Option<ValidatorL1VoteAction>"),
          (0x46bae40, "second", ACTION % (GLOBAL, OWNED)),
          (0x46c3d40, "second", ACTION % (GLOBAL, NAMED)),
          (0x46acb20, "second", "<SetUsdcEvmContract as Serialize>::serialize::" + JSON),
          (0x46af7d0, "second", "<RegisterAsset as Serialize>::serialize::" + JSON),
          (0x46b10d0, "second", "<GasAuctionChangeParams as Serialize>::serialize::" + JSON),
          (0x46b2340, "second", "<TokenChange as Serialize>::serialize::" + JSON),
          (0x46c6c90, "second", "<SetGossipPriority as Serialize>::serialize::" + JSON),
          (0x4718f70, "second", "<Compound%s as SerializeStruct>::serialize_field::<Option<Text>>" % PRETTY),
          (0x472c910, "second", "<TaggedSerializer%s as Serializer>::serialize_newtype_variant::<Vec<Index>>" % JSON),
          (0x472f400, "second", "<Compound%s as SerializeTupleVariant>::serialize_field::<GasAuctionChange>" % PRETTY),
          (0x47325c0, "second", "<Compound%s as SerializeStructVariant>::serialize_field::<Option<Nz>>" % PRETTY),
          (0x46cde00, "second", ACTION % (VALIDATOR, OWNED)),
          (0x46d0470, "second", ACTION % (VALIDATOR, NAMED)),
          (0x50cd9b0, "third", ACTION % (VALIDATOR, NAMED)),
          (0x50d0cc0, "third", ACTION % (VALIDATOR, OWNED)),
          (0x50cee10, "json", ACTION % (VALIDATOR, PRETTY)),
          (0x50d20a0, "json", ACTION % (VALIDATOR, COMPACT))]


def tables(objects, role):
    """The exception table, if there is one, and the frame record of a function."""
    (f, s), = [(f, s) for f in objects.files for s in f["symbols"]
               if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF" and objects.role(f, s) == role]
    elf, section = f["elf"], s["st_shndx"]
    lsda, frames = elf.get_section_index(".gcc_except_table." + s.name), elf.get_section_index(".eh_frame")
    at = {}
    for offset, r in f["relocs"][frames].items():
        n = f["symbols"][r["r_info_sym"]]["st_shndx"]
        if n == section or lsda is not None and n == lsda:
            at[n] = offset
    data, start = objects.data(f, frames), at[section] - 8
    end = start + 4 + struct.unpack_from("<I", data, start)[0]
    if lsda is None:
        require(data[start+16] == 0, "no exception table")
        return dict(lsda="", frame=data[start+17:end].hex())
    require(data[start+16] == 4 and at[lsda] == start + 17, "place of the exception table pointer")
    return dict(lsda=objects.data(f, lsda).hex(), frame=data[start+21:end].hex())


def copies(objects, role):
    """Which copy each call goes to, for callees that the build compiled more than once."""
    names, calls = {}, {}
    for f in objects.files:
        for s in f["symbols"]:
            if s["st_info"]["type"] == "STT_FUNC" and s["st_info"]["bind"] == "STB_GLOBAL" and s["st_shndx"] != "SHN_UNDEF":
                names.setdefault(objects.role(f, s), set()).add(s.name)
    (f, s), = [(f, s) for f in objects.files for s in f["symbols"]
               if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF" and objects.role(f, s) == role]
    for offset, r in f["relocs"][s["st_shndx"]].items():
        callee = f["symbols"][r["r_info_sym"]]
        if callee.name and callee["st_info"]["type"] in ("STT_FUNC", "STT_NOTYPE"):
            known = names.get(objects.role(f, callee), ())
            if len(known) > 1 and callee.name in known:
                calls[str(offset - s["st_value"])] = [objects.role(f, callee), sorted(known).index(callee.name)]
    return calls


def extract(directory):
    out = []
    for kind in ("second", "third", "json"):
        objects = readers.Objects(directory / kind / "objects")
        rows = list(objects.functions())
        sizes = {}
        for m in rows:
            sizes.setdefault(m["role"], set()).add(len(m["body"])//2)
        first = len(out)
        for _, _, role in filter(lambda p: p[1] == kind, PLACES):
            m, = [m for m in rows if m["role"] == role]
            called = {f["role"] for f in m["fields"] if "role" in f}
            out.append(dict(m, kind=kind, copies=copies(objects, role), **tables(objects, role),
                            callee_sizes={r: sorted(sizes[r]) for r in sorted(called) if r in sizes}))
        # Of interest only where these functions use more than one copy.
        used = {(name, n) for m in out[first:] for name, n in m["copies"].values()}
        for m in out[first:]:
            m["copies"] = {at: [name, n] for at, (name, n) in m["copies"].items() if sum(u[0] == name for u in used) > 1}
    require(not any("unread" in f for m in out for f in m["fields"]), "every constant is read")
    return out


def target_tables(image, start):
    """The address of the exception table and the frame record of a function of #115."""
    section = next(s for s in image.sections if s["name"] == ".eh_frame")
    data, base = image.read(section["address"], section["size"], ".eh_frame"), section["address"]
    at = 0
    while at < len(data):
        size, = struct.unpack_from("<I", data, at)
        if size == 0:
            break
        if struct.unpack_from("<I", data, at + 4)[0] and \
                base + at + 8 + struct.unpack_from("<i", data, at + 8)[0] == start:
            end = at + 4 + size
            if data[at+16] == 0:
                return None, data[at+17:end].hex()
            require(data[at+16] == 4, "augmentation")
            return base + at + 17 + struct.unpack_from("<i", data, at + 17)[0], data[at+21:end].hex()
        at += 4 + size
    raise ValueError("no frame record")


def replay(models, image=None):
    image, by_role = image or readers.Image(), {(m["kind"], m["role"]): m for m in models}
    require(len(by_role) == len(models), "one model for each function")
    records, callee, apart = [], {}, {}
    for start, kind, role in PLACES:
        m = by_role[kind, role]
        size = len(m["body"])//2
        require(image.fdes[start] - start == size, "extent")
        code = image.read(start, size, ".text")
        edges = readers.match(m, code, start, image)
        require(edges is not None, f"match of {start:#x}")
        several = {name for name, _ in m["copies"].values()}
        edges = [(name, dest) for name, dest in edges if name not in several]
        for at, (name, n) in m["copies"].items():
            dest = start + int(at) + 4 + struct.unpack_from("<i", code, int(at))[0]
            edges.append((f"{name} (copy {n} of build {kind})", dest))
            apart.setdefault((readers.crate(start), kind, name), {}).setdefault(n, set()).add(dest)
        for name, dest in edges:
            callee.setdefault((readers.crate(start), name), set()).add(dest)
        lsda, frame = target_tables(image, start)
        table = bytes.fromhex(m["lsda"])
        require((lsda is None) == (not table), "exception table")
        require(not table or image.read(lsda, len(table), ".gcc_except_table") == table, "exception table")
        require(frame == m["frame"], "frame record")
        fixed = {f["offset"]+j for f in m["fields"] for j in range(4)}
        records.append(dict(start=start, end=start+size, sha256=digest(code), model=models.index(m), lsda=lsda,
                            raw_equal=sum(a == b for a, b in zip(code, bytes.fromhex(m["body"]))),
                            outside=size-len(fixed)))
    require(all(len(v) == 1 for v in callee.values()), "one place for each callee")
    require(all(len(set().union(*v.values())) == len(v) for v in apart.values()), "another place for each copy")
    for start, _, role in PLACES:
        require(callee.get((readers.crate(start), role), {start}) == {start}, "calls between the functions")
    calls = []
    for (crate, role), (dest,) in sorted((k, tuple(v)) for k, v in callee.items()):
        size = {n for m in models for n in m["callee_sizes"].get(role.split(" (copy ")[0], ())}
        # A PLT entry has no frame record of its own.
        calls.append(dict(crate=crate, role=role, target=dest, compiled_sizes=sorted(size),
                          size=image.fdes[dest]-dest if dest in image.fdes else None))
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
        records.write_text(json.dumps(proof, separators=(",", ":")) + "\n", encoding="utf-8")
        bodies.write_bytes(image)
    require(json.loads(records.read_bytes()) == proof and bodies.read_bytes() == image, "packet drift")
    print(HERE.name, SHA, "builds", len(args.builds))
    for r in proof["records"]:
        print(f"{r['start']:#x} {r['end']-r['start']} bytes, {r['raw_equal']} equal before placement, "
              f"{r['outside']} outside relocations, all equal; {'LSDA and ' if r['lsda'] else ''}CFI equal")
    local = [c for c in proof["calls"] if c["compiled_sizes"]]
    print("callees with one place", len(proof["calls"]), "compiled here", len(local),
          "with the size of the target", sum(c["size"] in c["compiled_sizes"] for c in local))


if __name__ == "__main__":
    main()
