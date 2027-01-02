"""Confirm the actual 12 helper bodies reached by the 27 originally disputed calls."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-009-i3910-decode-followup")
import replay as previous  # noqa: E402

prior, require, uc = previous.prior, previous.require, previous.uc


def places(rows, meta):
    children = {r["start"]: r for r in rows[1:]}
    found = {}
    uses = 0
    for f, rel in zip(rows[0]["fields"], meta["relocations"], strict=True):
        if f["to"] not in children:
            continue
        r = children[f["to"]]
        c = f["compiled"]
        require(c["function"] == r["symbol"] and c["size"] == r["bytes"] and c["sha256"] == r["sha256"],
                "wrong helper")
        va = rel["value"] + rel["addend"] + 4
        if f["kind"] == 9:
            require(rel["got"][1:3] == [8, va], "wrong GOT helper")
        data = (va - f["delta"], rel["linked_function_sha256"])
        require(found.setdefault(f["to"], data) == data, "inconsistent duplicate")
        uses += 1
    require(uses == 27 and set(found) == set(children), "missing call or helper")
    return found


def sources(built, rows, meta):
    """A normalized symbol may occur in several units. Follow this caller's ET_REL."""
    parent = meta["object"]
    blob = (built / "deps" / parent["file"]).read_bytes()
    require(prior.digest(blob) == parent["object_sha256"], "parent object identity")
    obj = uc.Object(blob)
    (sec, offset), = [(s, o) for names, s, o, n in obj.functions()
                     if n == rows[0]["bytes"] and rows[0]["symbol"] in map(prior.refs.plain, names)]
    targets = {r["start"] for r in rows[1:]}
    where = {}
    for f in rows[0]["fields"]:
        if f["to"] not in targets:
            continue
        kind, sym, add = obj.relocations(sec)[offset + f["offset"]]
        _, _, section, value, _ = obj.syms[sym]
        require(kind == f["kind"] and add == -4 and f["delta"] == 0, "unexpected helper operand")
        binding = (parent["file"], section, value) if section else obj.symbol(sym)
        require(where.setdefault(f["to"], binding) == binding, "inconsistent object references")
    return where


def capture(built, rows, meta):
    image = uc.Image((built / "decode-reference").read_bytes())
    require(prior.digest(image.data) == meta["elf_sha256"], "wrong ELF")
    where = places(rows, meta)
    bindings = sources(built, rows, meta)
    by_name = {r["symbol"]: r for r in rows[1:]}
    sizes = {r["bytes"] for r in rows[1:]}
    out = {}
    for path in sorted((built / "deps").glob("decode_reference-*.o")):
        blob = path.read_bytes()
        if "no-opt" in path.name or blob[:4] != b"\x7fELF" or struct.unpack_from("<HH", blob, 16) != (1, 62):
            continue
        obj = uc.Object(blob)
        for names, sec, off, n in obj.functions():
            if n not in sizes:
                continue
            for name in set(map(prior.refs.plain, names)) & by_name.keys():
                row = by_name[name]
                key = row["start"]
                binding = bindings[key]
                if isinstance(binding, tuple):
                    if (path.name, sec, off) != binding:
                        continue
                elif binding not in names:
                    continue
                if n != row["bytes"]:
                    continue
                code, fields = obj.body(sec, off, n)
                if prior.masked_hash(code, row["fields"]) != row["sha256"]:
                    continue
                require(fields == tuple(prior.masks(row["fields"])), "wrong object mask")
                va, sha = where[key]
                linked = image.body(va, n)
                require(prior.digest(linked) == sha and prior.masked_hash(linked, row["fields"]) == row["sha256"],
                        "different linked helper")
                require(key not in out, "ambiguous helper")
                out[key] = {"definition": "local" if isinstance(binding, tuple) else "export",
                            "object": path.name, "object_sha256": prior.digest(blob),
                            "section": sec, "offset": off, "linked_va": hex(va), "linked_sha256": sha,
                            "object_frame": previous.fields(obj.frame(sec, off)),
                            "linked_frame": previous.fields(image.frame(va))}
    require(set(out) == set(where), f"missing helpers {sorted(set(where) - set(out))}")
    return out


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    parser.add_argument("--built", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(args.built or not args.write, "recording requires a fresh build")
    rows = previous.read(HERE / "records.json")
    meta = previous.read(HERE / "link.json")
    target = prior.refs.Target()
    require(prior.digest(target.elf.data) == prior.SHA, "target digest")
    where = places(rows, meta)
    saved = HERE / "children.json"
    proof = capture(args.built, rows, meta) if args.built else previous.read(saved)
    require(set(proof) == set(where), "helper inventory")
    lines = ["callee\tlinked_va\tfde\tfde_bytes\tcie\tlsda\tlsda_bytes\tobject_diff\tlinked_diff"]
    damaged = 0
    for row in rows[1:]:
        prior.verify.check(target, row)
        key = row["start"]
        va, sha = where[key]
        frame = target.elf.frame(int(key, 16))
        sample = json.loads(json.dumps(proof[key]))
        require(sample["linked_va"] == hex(va) and sample["linked_sha256"] == sha, "changed helper link")
        node = json.loads(json.dumps(previous.fields(frame)))
        changes = [",".join(uc.differences(sample[name], node)) or "-"
                   for name in ("object_frame", "linked_frame")]
        require(changes == ["-", "-"], f"helper unwind changed {key}")
        lines.append("\t".join(map(str, [key, hex(va), hex(frame["fde"]), 16 + len(frame["cfa"]),
            hex(frame["cie_va"]), hex(frame["lsda_va"]) if frame["lsda_va"] else "-",
            len(frame["lsda"] or b""), *changes])))
        for i, field in enumerate(row["fields"]):
            wrong = dict(row, fields=list(row["fields"]))
            wrong["fields"][i] = dict(field, to="invalid")
            try:
                prior.verify.check(target, wrong)
            except ValueError:
                damaged += 1
            else:
                raise ValueError(f"changed destination accepted in {key}")
    require(damaged == 154, "missing corruption cases")
    table = "\n".join(lines) + "\n"
    if args.write:
        saved.write_text(json.dumps(proof, indent=2) + "\n")
        (HERE / "children.tsv").write_text(table)
    require((HERE / "children.tsv").read_text() == table, "frame table")
    require(previous.read(saved) == json.loads(json.dumps(proof)), "helper evidence changed")
    print("PASS 27 actual uses of 12 helper symbols, 154 damaged node destinations rejected")
    print("PASS all 12 object and linked unwind records match the corresponding node frames")


if __name__ == "__main__":
    main()
