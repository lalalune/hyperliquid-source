"""RE-005 #3912. Match eight JSON readers of the action and bridge state of #115."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "third_json_readers", HERE.parent / "RE-012-node115-third-json-readers/replay.py")
third = importlib.util.module_from_spec(spec)
spec.loader.exec_module(third)
readers, require, digest, SHA = third.readers, third.require, third.digest, third.SHA

STATUS = "<QuorumStatus<%s> as Deserialize>::deserialize::<&mut Deserializer<StrRead>>"
LINK = "<VariantAccess<StrRead> as VariantAccess>::struct_variant::<" \
       "<<SetUsdcEvmContract as Deserialize>::__Visitor as Visitor>::__Visitor>"
STAKING = third.STRUCT % "Staking"
PLACES = [(0x289ae20, STATUS % "DestinationAndUsd"), (0x289b1a0, STATUS % "UserAndUsd"),
          (0x36784f0, STATUS % "UserAndUsd"), (0x3678c30, STATUS % "DestinationAndUsd"),
          (0x3fa23f0, LINK), (0x4013a70, third.STRUCT % "L1VoteStakes"),
          (0x4050b60, third.STRUCT % "ActionTracker"), (0x408c260, STAKING)]
# One of these readers calls another.
CALLS = {("second", third.STRUCT % "L1VoteStakes"): 0x4013a70}
FIELD = "EnumAccess>::variant_seed::<PhantomData<<QuorumStatus<_> as Deserialize>::__Field>>"
NAMES = {"<<<SetUsdcEvmContract as Deserialize>::__Visitor as Visitor>::__Visitor as Expected>::fmt":
         "struct variant SetUsdcEvmContract::Link",
         **{third.NAMING % t: "struct " + t for t in ("ActionTracker", "L1VoteStakes", "Staking")}}
# Functions of other packets, compared again without a claim.
HELPERS = [(crate, f"<{kind}<StrRead> as {FIELD}") for crate in ("first", "second")
           for kind in ("VariantAccess", "UnitVariantAccess")] + [("second", name) for name in NAMES] + [
    ("second", third.JSON + "deserialize_u64::<<NonZero<u64> as Deserialize>::NonZeroVisitor>")]


def crate(start):
    """The reader crate that a function calls into."""
    return "first" if start < 0x3000000 else "second"


def extract(directory):
    objects = readers.Objects(directory / "objects")
    rows, out = list(objects.functions()), []
    for role in sorted({r for _, r in PLACES}):
        m, = [m for m in rows if m["role"] == role]
        out.append(dict(m, **third.tables(objects, role)))
    for role in sorted({r for _, r in HELPERS}):
        m, = [m for m in rows if m["role"] == role]
        out.append(m)
    require(not any("unread" in f for m in out for f in m["fields"]), "every constant is read")
    return out


def replay(models, image=None):
    image, by_role = image or readers.Image(), {m["role"]: m for m in models}
    require(len(by_role) == len(models), "one model for each function")
    records, callee = [], {}
    for start, role in PLACES:
        m = by_role[role]
        size = len(m["body"])//2
        require(image.fdes[start] - start == size, "extent")
        code = image.read(start, size, ".text")
        edges = readers.match(m, code, start, image)
        require(edges is not None, f"match of {start:#x}")
        for name, dest in edges:
            callee.setdefault((crate(start), name), set()).add(dest)
        lsda, frame = third.target_tables(image, start)
        table = bytes.fromhex(m["lsda"])
        require(image.read(lsda, len(table), ".gcc_except_table") == table, "exception table")
        require(frame == m["frame"], "frame record")
        fixed = {f["offset"]+j for f in m["fields"] for j in range(4)}
        records.append(dict(start=start, end=start+size, sha256=digest(code), model=models.index(m), lsda=lsda,
                            raw_equal=sum(a == b for a, b in zip(code, bytes.fromhex(m["body"]))),
                            outside=size-len(fixed)))
    for area, role in HELPERS:
        dest, = callee[area, role]
        edges = readers.match(by_role[role], image.read(dest, image.fdes[dest]-dest, ".text"), dest, image)
        require(edges is not None, f"match of {role}")
        for name, to in edges:
            callee.setdefault((area, name), set()).add(to)
    for role, title in NAMES.items():
        require(readers.text_of(by_role[role]) == title, "name of the type")
    require(all(len(v) == 1 for v in callee.values()), "one place for each callee")
    require(all(callee[key] == {dest} for key, dest in CALLS.items()), "call between the readers")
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


if __name__ == "__main__":
    main()
