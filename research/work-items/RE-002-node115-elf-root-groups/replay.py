"""RE-002 #3929. Search every #115 FDE for the child-list helpers behind root visitors."""
from pathlib import Path
import argparse
import importlib.util
import json
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "root_visitors", HERE.parent / "RE-002-node115-elf-root-visitors/replay.py")
visitors = importlib.util.module_from_spec(spec)
spec.loader.exec_module(visitors)
require, digest, SHA = visitors.require, visitors.digest, visitors.SHA

GOTPCREL = 9
COUNTS = range(1, 11)
ROLES = {"drop_in_place": "drop", "_Unwind_Resume": "resume", "panic_in_cleanup": "abort",
         "memcpy": "copy"}
CALLERS = [("RE-002-node115-elf-root-visitors", -1), ("RE-002-node115-elf-root-maps", "group")]


def extract(directory):
    """One body per payload class and child count, with named call edges."""
    out = []
    for kind in ("large", "small"):
        found = {}
        for path in sorted((directory / kind).glob("*.o")):
            with path.open("rb") as stream:
                elf = ELFFile(stream)
                symbols = elf.get_section_by_name(".symtab")
                for sym in symbols.iter_symbols():
                    if sym["st_info"]["type"] != "STT_FUNC" or "6groups5group" not in sym.name:
                        continue
                    section = elf.get_section(sym["st_shndx"])
                    body = section.data()
                    require(sym["st_value"] == 0 and sym["st_size"] == len(body), "STT_FUNC size")
                    rela = elf.get_section_by_name(".rela" + section.name)
                    fields = []
                    for r in rela.iter_relocations() if rela else []:
                        ref = symbols.get_symbol(r["r_info_sym"])
                        name = ref.name or elf.get_section(ref["st_shndx"]).name
                        role, = [v for k, v in ROLES.items() if k in name]
                        fields.append(dict(offset=r["r_offset"], kind=r["r_info_type"],
                                           addend=r["r_addend"], role=role))
                    count, = [n for n in COUNTS if b"\x48\x83\x7f\x10" + bytes([n]) in body[:64]]
                    require(count not in found, "one body per child count")
                    found[count] = dict(payload=kind, count=count, body=body.hex(),
                                        fields=sorted(fields, key=lambda f: f["offset"]))
        require(set(found) == set(COUNTS), "helper population")
        out += [found[n] for n in COUNTS]
    return out


def match(model, code, start, image):
    body = bytes.fromhex(model["body"])
    covered = {f["offset"]+i for f in model["fields"] for i in range(4)}
    if len(body) != len(code) or any(
            a != b for i, (a, b) in enumerate(zip(body, code)) if i not in covered):
        return None
    edges = []
    for f in model["fields"]:
        value, = struct.unpack_from("<i", code, f["offset"])
        dest = start + f["offset"] + value - f["addend"]
        if f["kind"] == GOTPCREL:
            dest = image.relative.get(dest)
        if f["role"] != "resume":
            require(dest in image.fdes, "call FDE")
        else:
            require(image.read(dest, 2, ".plt") == b"\xff\x25", "unwind stub")
        edges.append(dest)
    return edges


def callers():
    """Helper destinations and child counts resolved by the two visitor packets."""
    out = {}
    for packet, key in CALLERS:
        proof = json.loads((HERE.parent / packet / "records.json").read_bytes())
        for row in proof["records"]:
            fields = proof["models"][row["model"]]["fields"]
            at = key if key == -1 else [f.get("role") for f in fields].index(key)
            seen = out.setdefault(row["edges"][at], [row.get("count", 3), 0])
            require(seen[0] == row.get("count", 3), "one child count per helper")
            seen[1] += 1
    return out


def replay(models):
    image = visitors.Image()
    sizes = {}
    for i, m in enumerate(models):
        sizes.setdefault(len(m["body"])//2, []).append(i)
    rows, trials = [], 0
    for start, end in sorted(image.fdes.items()):
        for i in sizes.get(end-start, []):
            trials += 1
            code = image.read(start, end-start, ".text")
            edges = match(models[i], code, start, image)
            if edges is not None:
                body = bytes.fromhex(models[i]["body"])
                rows.append(dict(start=start, end=end, model=i, count=models[i]["count"],
                                 sha256=digest(code), edges=edges,
                                 raw_equal=sum(a == b for a, b in zip(body, code))))
    require(len({r["start"] for r in rows}) == len(rows), "ambiguous payload")
    known = callers()
    require({r["start"]: r["count"] for r in rows} == {k: v[0] for k, v in known.items()},
            "helper callers")
    for r in rows:
        r["callers"] = known[r["start"]][1]
    require(len({e for r in rows for f, e in zip(models[r["model"]]["fields"], r["edges"])
                 if f["role"] == "drop"}) == 1, "one slot drop")
    return dict(target_sha256=SHA, trials=trials, models=models, records=rows)


def image_of(models):
    return b"".join(bytes.fromhex(m["body"]) for m in models)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
    if args.builds:
        models = extract(args.builds[0])
        for build in args.builds[1:]:
            require(extract(build) == models, "object drift")
    else:
        models = json.loads(records.read_bytes())["models"]
    proof = replay(models)
    if args.write:
        require(len(args.builds) == 2 and args.builds[0].resolve() != args.builds[1].resolve(),
                "two builds required")
        records.write_text(json.dumps(proof, separators=(",", ":")) + "\n", encoding="utf-8")
        bodies.write_bytes(image_of(models))
    require(json.loads(records.read_bytes()) == proof and bodies.read_bytes() == image_of(models),
            "packet drift")
    rows = proof["records"]
    print(HERE.name, SHA, "builds", len(args.builds))
    print("trials", proof["trials"], "matches", len(rows), "callers", sum(r["callers"] for r in rows))
    print("bytes", sum(r["end"]-r["start"] for r in rows),
          "relocation", sum(4*len(models[r["model"]]["fields"]) for r in rows),
          "raw equal", sum(r["raw_equal"] for r in rows))
    for r in rows:
        print(hex(r["start"]), models[r["model"]]["payload"], "children", r["count"],
              "bytes", r["end"]-r["start"], "callers", r["callers"])
