"""RE-002 #3929. Match the MessagePack readers of the enums with struct variants, and of more structs, in #115."""
from pathlib import Path
import argparse
import importlib.util
import json
import re

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "rmp_message_readers", HERE.parent / "RE-002-node115-elf-rmp-message-readers/replay.py")
before = importlib.util.module_from_spec(spec)
spec.loader.exec_module(before)
base, readers, match, require, SHA = before.base, before.readers, before.match, before.require, before.SHA

# Functions of other crates that are instantiated without one of our types are support code.
TYPES = set(re.findall(r"pub (?:struct|enum) (\w+)", (HERE / "types/src/action.rs").read_text(encoding="utf-8")))
OWN = re.compile(before.OWN.pattern + r"|\b(Blob|DBlob|DWords|" + "|".join(sorted(TYPES)) + r")\b")


def landed():
    """Addresses that the two packets before this one match."""
    rows = json.loads((before.HERE / "records.json").read_bytes())["records"]
    return before.landed() | {r["start"] for r in rows if r["own"]}


def replay(models):
    """As in the packet before, with the functions of both packets as support here."""
    proof, known = before.replay(models), landed()
    for row in proof["records"]:
        row["own"] = bool(OWN.search(proof["models"][row["model"]]["role"])) and row["start"] not in known
    return proof


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
    if args.builds:
        compiled = base.extract(args.builds[0])
        for build in args.builds[1:]:
            require(base.extract(build) == compiled, "object drift")
    else:
        compiled = json.loads(records.read_bytes())["models"]
    proof = replay(compiled)
    if args.write:
        require(len({b.resolve() for b in args.builds}) == 2, "two builds required")
        records.write_text(json.dumps(proof, separators=(",", ":")) + "\n", encoding="utf-8")
        bodies.write_bytes(base.image_of(proof["models"]))
    require(json.loads(records.read_bytes()) == proof and bodies.read_bytes() == base.image_of(proof["models"]),
            "packet drift")
    rows = [r for r in proof["records"] if r["own"]]
    print(HERE.name, SHA, "builds", len(args.builds))
    print("records", len(rows), "bytes", sum(r["end"]-r["start"] for r in rows), "outside relocations",
          sum(r["outside"] for r in rows), "raw equal", sum(r["raw_equal"] for r in rows),
          "support", len(proof["records"]) - len(rows))
    print("called functions", len(proof["calls"]), "with one target", sum(len(c["targets"]) == 1 for c in proof["calls"]))


if __name__ == "__main__":
    main()
