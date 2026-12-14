"""Resolve writer calls in ten non-overlapping BuildHasher bodies."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
H = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-rate-hashes-link/rebuild.py"))
G, Y, U, S, T, F, digest, read, require = (
    H[k] for k in ("G", "Y", "U", "S", "T", "F", "digest", "read", "require")
)
INPUT = {
    2: {0x2ac9ab0},
    4: {0x156b510, 0x156b770, 0x156b8d0, 0x1726f20, 0x2ac9850, 0x4744330, 0x4744490},
    13: {0x14672b0, 0x2ac96f0},
}
UNITS = {
    340: H["CGUS"][13],
    352: H["CGUS"][4],
    363: "9180c52f7563bcd776116c9f6126ea73ee488587111a24bc4e256c45fabb99c5",
    366: "b0782a8aca0f56f198961933aafbf439c47d8fed4771ca2508924d325cda8155",
    604: "b0782a8aca0f56f198961933aafbf439c47d8fed4771ca2508924d325cda8155",
}


def corroborate(p, path, stamps, facts, compiled):
    raw, db = (path / "placed.bin").read_bytes(), (path / "comparison.json").read_bytes()
    require((digest(raw), digest(db)) == stamps and json.loads(db)["target_sha256"] == S["TARGET"],
            "previous partial evidence")
    facts["previous"] = stamps
    reports = {r["start"]: r for r in json.loads(db)["records"] if r["start"] in p.rows}
    for v, row in p.rows.items():
        key = row["source"]["body_sha256"]
        prior = p.reg[v]["source"]
        if prior["body_sha256"] == key:
            require(v not in reports, "no earlier substitution")
            continue
        r = reports[v]
        obj, t, code, refs = compiled[key]
        native = read(p.text, v, len(code))
        placed, trial = bytearray(code), bytearray(code)
        remaining = {f["offset"] for f in r["relocations"]}
        for (j, k, a, s), q in zip(refs, r["destinations"], strict=True):
            struct.pack_into("<i", trial, j, q-v-j+a)
            if j not in remaining:
                placed[j:j+4] = trial[j:j+4]
        off = r["source_offset"]
        require(r["id"] == row["id"] and r["unlinked_sha256"] == key and
                r["before_raw_equal_bytes"] == row["original_equal"] and r["trial_sha256"] == digest(trial) and
                r["source_body_sha256"] == prior["body_sha256"] == digest(placed) and
                off == prior["offset"] and placed == raw[off:off+len(code)], "prior and rejected operands")
        for tag, data in (("raw", placed), ("trial", trial)):
            require(r[tag+"_difference_offsets"] == [j for j, b in enumerate(data) if b != native[j]],
                    "previous mismatch positions")
        facts["prior_substitutions"].append(r)
    require(len(facts["prior_substitutions"]) == 6, "six prior partials")


def source(p, row, obj, name, blob, facts):
    v, n = row["start"], row["end"]-row["start"]
    (file, t), = [(x, y) for key, (x, y) in p.symbols.items()
                  if T["report_name"](key) == name and y["st_info"]["type"] == "STT_FUNC"]
    group, hits = G["section"](p, file, t)
    key = row["source_body_sha256"]
    off = row.get("source_body_offset", row.get("source_offset"))
    reg = p.reg[v].get("prior_candidate", p.reg[v])["source"]
    require(v in hits and obj.name == file.filename and row["end"] == p.frames[v] and
            off == reg["offset"] and reg["body_sha256"] == key == digest(group[2]) and
            group[2] == blob[off:off+n], "original member")
    require([(r["offset"], r.get("kind", r.get("type")), r["addend"], r["width"]) for r in row["relocations"]]
            == [(j, k, a, 4) for j, k, a, s in group[3]], "relocation identity")
    G["register"](p, v, group, facts)
    facts["sources"][v]["candidates"] = hits
    return group


def compare(args):
    p = S["Placement"](args.build)
    facts = U["registry"](p, args)
    facts.update(census={i: H["CENSUS"][i] for i in INPUT}, units=UNITS)
    compiled, predicted, controls = {}, {}, set()
    for wave, addresses in INPUT.items():
        key = "wave13-monomorph" if wave == 13 else f"thinlto-wave{wave}"
        path = PACKET.parent / f"RE-002-node115-{key}-census"
        data, archive = (path / "census.json").read_bytes(), (path / "bodies.bin").read_bytes()
        require(digest(data) == H["CENSUS"][wave], "pinned census")
        for row in json.loads(data)["windows" if wave == 13 else "records"]:
            v = row["start"]
            if v not in addresses:
                continue
            unit = args.wave13 / H["MONO"] if wave == 13 else args.build / row["cgu"]
            require(digest(unit.read_bytes()) == UNITS[row["end"]-v], "complete compiler object")
            p.symbols, _ = T["objects"]([unit])
            symbol = row["source_symbol"] if wave == 13 else row["symbol"]
            group = source(p, row, unit, symbol, archive, facts)
            compiled[digest(group[2])] = group
            links = []
            for ref in group[3]:
                opts, role, support = Y["options"](p, group[0], ref, {})
                j = ref[0]
                if role == "callee":
                    q = min(opts, key=lambda addr: abs(addr-v))
                    require(len(opts) == 16 and support["size"] == 471 and p.frames[q]-q == 471 and
                            p.reg[q]["target_body_sha256"] == p.reg[q]["source"]["body_sha256"] ==
                            digest(read(p.text, q, 471)), "nearest exact writer")
                    f = F["field"](ref, role, q, support)
                    f["basis"] = "nearest"
                    controls.update((v, j, alt) for alt in opts if alt != q)
                else:
                    require(role == "vector", "aligned constant")
                    q, = opts
                    f = F["field"](ref, role, q, support)
                links.append(f)
            require(len({f["destination"] for f in links if f["role"] == "callee"}) == 1, "one writer per body")
            predicted[v] = links, []
    require(set(p.rows) == set.union(*INPUT.values()) and len(compiled) == 5, "all five templates")
    corroborate(p, args.prior / H["EARLIER"], (H["PLACED"], H["DETAIL"]), facts, compiled)
    return G["finish"](p, compiled, predicted, facts, controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("wave13", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
