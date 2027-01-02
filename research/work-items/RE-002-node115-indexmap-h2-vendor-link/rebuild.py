"""Rebuild the five Wave 5 h2 IndexMap methods from the public rlib."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tarfile
import tempfile

PACKET = Path(__file__).resolve().parent
K = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-wave21-core-link/rebuild.py"))
W, Q, J, R, S, T, F, digest, fields, read, require = (
    K[k] for k in ("W", "Q", "J", "R", "S", "T", "F", "digest", "fields", "read", "require")
)
BASE = "7f428a7edbda5d8fe3f940cf3f64d025338df61ff36ea4a7a51479a14f04eb57"
WAVE = PACKET.parent / "RE-002-node115-rust-vendor-wave5-census"
CENSUS = "8d1aa7eb2e738fd10eb7375fd228dfe256898fb6fc7c9e67861868230229c7f2"
ARCHIVE = "6352e6ad579913d9402b7f79eebe22c5ee6f2807ac0524ce14d03781ea74e86f"
LOCK = "f5fa94459fbe50e080522f06d528d83f248f7706c9ae4511a803815d66020178"
LANE = "w5_rlib_exact"
PRIOR = "65d9e6d39b5421683262fdc0d80252c390b9a2e5fd7925ffeb69c2c011e3650d"


def vendor(p, registry, inputs, select):
    require(digest(registry) == BASE, "original registry")
    reg = {r["start"]: r for r in json.loads(registry)["windows"] if r["target"] == "node115"}
    p.md = W["capstone"].Cs(W["capstone"].CS_ARCH_X86, W["capstone"].CS_MODE_64)
    p.rows, p.got_options = {}, {}
    p.alloc_error, = [v for v, r in reg.items() if r["label"] == "alloc::alloc::handle_alloc_error"]
    W["A"]["imports"](p)
    facts = dict(baseline_sha256=BASE, prior_substitutions=[], imports={}, source={}, excluded=[])
    requests = {}
    for lane, (directory, census, bodies, lock) in inputs.items():
        raw = (directory / "census.json").read_bytes()
        archive = (directory / "bodies.bin").read_bytes()
        require((digest(raw), digest(archive), digest((directory / lane / "Cargo.lock").read_bytes())) ==
                (census, bodies, lock), "published compiler census")
        facts["imports"][lane] = dict(census=census, archive=bodies, lock=lock)
        for w in json.loads(raw)["records"]:
            if w["build"] != lane or not select(w):
                continue
            v, key = w["start"], w["source_body_sha256"]
            r = reg[v]
            n = r["end"]-v
            native = read(p.text, v, n)
            require(w["end"] == r["end"] == p.frames[v] and
                    digest(native) == w["target_body_sha256"] == r["target_body_sha256"], "target FDE")
            if r["source"]["body_sha256"] == r["target_body_sha256"]:
                facts["excluded"].append(v)
                continue
            off = w["source_offset"]
            code = archive[off:off+n]
            require(digest(code) == key == r["source"]["body_sha256"] and off == r["source"]["offset"],
                    "uncorrected compiler source")
            p.rows[v] = dict(r, alternate_id=r["id"], original_equal=sum(a == b for a, b in zip(code, native)))
            requests.setdefault(lane, {})[key] = w
    p.omit = set(p.rows)
    return requests, facts


def materialize(p, requests, facts):
    sizes = {r["end"]-r["start"] for r in requests.values()}
    result = {}
    for name, (obj, t) in p.symbols.items():
        if t["st_info"]["type"] != "STT_FUNC" or t["st_size"] not in sizes:
            continue
        raw = obj.get_section(t["st_shndx"]).data()
        key = digest(raw)
        if key not in requests or key in result:
            continue
        w = requests[key]
        if w["symbol"].split("17h")[0] != name.split("17h")[0]:
            continue
        refs = fields(obj, t)
        layout = [(q["offset"], q["kind"], q["addend"], q["width"]) for q in w["relocations"]]
        require(t["st_size"] == len(raw) and not t["st_value"] and
                layout == [(j, k, a, 4) for j, k, a, s in refs] and
                all(raw[j:j+4] == bytes(4) for j, k, a, s in refs), "unaltered source and fields")
        hits = J["compatible"](p, raw, layout)
        require(all(v in hits for v, r in p.rows.items() if r["source"]["body_sha256"] == key), "FDE layout")
        facts["source"][key] = dict(original=w["symbol"], member=w["cgu"], rebuilt=name, size=len(raw))
        result[key] = obj, t, raw, refs
    require(result.keys() == requests.keys(), "all compiler templates")
    return result


def external(p, facts):
    raw = (PACKET.parent / "RE-002-node115-indexmap-wave21-erase-link/linked-comparison.json").read_bytes()
    require(digest(raw) == PRIOR, "outside linked panic references")
    slots = {}
    for row in json.loads(raw)["records"]:
        v = int(row["id"].rsplit("-", 1)[1], 16)
        require(v not in p.rows and p.frames[v] == v+row["length"], "disjoint external witness")
        for f in row["fields"]:
            if f["role"] != "GOT":
                continue
            j = f["offset"]
            q = v+j+4+struct.unpack("<i", read(p.text, v+j, 4))[0]
            require(q == f["destination"] and slots.setdefault(f["name"], q) == q, "outside slot agreement")
    facts.update(prior=PRIOR, external=slots)
    return slots


def coordinates(args, facts):
    mapping = K["markers"](facts)
    evidence = {}
    for version, key, line in (("2.7.1", "8c9c992b02b5b4c94ea26e32fe5bccb7aa7d9f390ab5c1221ff895bc7ea8b652", 716),
                               ("2.10.0", "fe4cd85333e22411419a0bcae1297d25e58c9443848b11dc6a86fefe8c78a661", 762)):
        name = "indexmap-"+version
        file = args.sources / (name+".crate")
        require(digest(file.read_bytes()) == key, "published IndexMap release")
        with tarfile.open(file) as archive:
            lines = archive.extractfile(name+"/src/map.rs").read().splitlines()
        evidence[version] = dict(archive=key, line=line, expression=digest(b"\n".join(lines[line-5:line+3])))
    require(len({e["expression"] for e in evidence.values()}) == 1, "same source expression")
    facts["map"] = evidence
    return mapping

def descriptors(p, labels):
    paths = dict(R["PATHS"])
    paths[b"/indexmap-2.7.1/src/map.rs"] = b"/z_vendor/indexmap/src/map.rs"
    data = {}
    for q, a in sorted(p.slots.items()):
        if not p.relro["sh_addr"] <= q <= p.relro["sh_addr"]+p.relro["sh_size"]-24:
            continue
        off = a-p.base
        if not 0 <= off < len(p.ro):
            continue
        _, n, line, col = struct.unpack("<QQII", read(p.relro, q, 24))
        if n > 255:
            continue
        for key, suffix in paths.items():
            if p.ro[off:off+n].endswith(suffix):
                data[q] = key, line, col
    blocks = []
    for addr, tag in data.items():
        if labels[addr] or tag[1:] != (762, 26):
            continue
        group = {data[q]: q for q in range(addr, addr+384, 24) if q in data and not labels[q]}
        if len(group) == 16:
            blocks.append(group)
    group, = blocks
    return paths, data, group


def placement(p, compiled):
    helpers = {}
    for obj, t, raw, refs in compiled.values():
        for j, k, a, s in refs:
            if k not in (4, 9) or s.name not in p.symbols and not isinstance(s["st_shndx"], int):
                continue
            x, y = p.resolve(obj, s)
            sec = x.get_section(y["st_shndx"])
            name, = [r for r in (*K["RESERVES"], K["REHASH"], K["GROW"], "11finish_grow") if r in sec.name]
            hits = J["compatible"](p, sec.data(), [(u, h, b, 4) for u, h, b, _ in fields(x, y)])
            helpers[name] = dict(size=len(sec.data()), sha256=digest(sec.data()), hits=hits)
    available = {r: min(helpers[r]["hits"], key=lambda q: abs(q-min(p.rows))) for r in (*K["RESERVES"], K["GROW"])}
    common = set.intersection(*({int(i.op_str, 16) for i in p.md.disasm(read(p.text, q, p.frames[q]-q), q)
                                if i.mnemonic == "call" and i.op_str.startswith("0x")} for q in available.values()))
    finish, = common
    grow = p.slot_for(available[K["GROW"]])
    require(not helpers["11finish_grow"]["hits"] and not helpers[K["REHASH"]]["hits"] and
            p.frames[finish]-finish == 233 and p.frames[p.got[grow+8]]-p.got[grow+8] == 1953,
            "distinct finish and rehash layouts")
    available.update({"11finish_grow": finish, K["GROW"]: grow, K["REHASH"]: grow+8})
    return available, helpers


def compare(args):
    p = S["Placement"](args.build)
    requests, facts = vendor(p, args.registry.read_bytes(), {LANE: (WAVE, CENSUS, ARCHIVE, LOCK)},
                             lambda w: w["crate"] == "indexmap" and w["cgu"].startswith("libh2-"))
    require(len(p.rows) == 5, "five h2 IndexMap methods")
    lib, = sorted((args.build / LANE / W["I"]["DEPS"]).glob("libh2-*.rlib"))
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["ar", "x", str(lib.resolve())], cwd=tmp, check=True)
        p.symbols, _ = T["objects"](list(sorted(Path(tmp).glob("*.rcgu.o"))))
    compiled = materialize(p, requests[LANE], facts)
    slots = external(p, facts)
    mapping = coordinates(args, facts)
    labels, _, _ = S["external_refs"](p.text, p.rows, set())
    paths, data, group = descriptors(p, labels)
    destinations, helpers = placement(p, compiled)
    controls, predicted = set(), {}
    seen = set()
    for v, row in sorted(p.rows.items()):
        obj, t, raw, refs = compiled[row["source"]["body_sha256"]]
        links = []
        for ref in refs:
            j, k, a, s = ref
            choices = []
            if s.name in p.imports:
                f = R["static_link"](p, obj, ref, {})
            elif s.name in slots:
                f = F["field"](ref, "external", slots[s.name], p.got[slots[s.name]])
                choices = list(slots.values())
            elif k == 2:
                x, y = p.resolve(obj, s)
                sec = x.get_section(y["st_shndx"])
                if sec.name.startswith(".data.rel.ro"):
                    path, line, col = S["R"]["source_location"](x, y)
                    name, = [key for key in paths if path.endswith(key)]
                    new = mapping.get((line, col), line) if name == R["CORE"] else line
                    if name.endswith(b"/map.rs") and line == 716:
                        new = facts["map"]["2.10.0"]["line"]
                    tag = name, new, col
                    seen.add(tag)
                    choices = [q for q, label in data.items() if label == tag]
                    f = F["field"](ref, "location", group[tag], dict(path=name.decode(), source=line, target=new, col=col))
                else:
                    text, choices = p.literal(x, y)
                    require(text == b"index not found", "swap removal literal")
                    dst, = [q for q in choices if not labels[q]]
                    f = F["field"](ref, "literal", dst, text.decode())
                f["basis"] = "unused"
            else:
                x, y = p.resolve(obj, s)
                name, = [n for n in destinations if n in x.get_section(y["st_shndx"]).name]
                if k == 4:
                    choices = helpers[name]["hits"]
                else:
                    choices = [q+(8 if name == K["REHASH"] else 0) for q, target in p.got.items()
                               if target in helpers[K["GROW"]]["hits"]]
                f = F["field"](ref, name, destinations[name], helpers[name]["sha256"])
                f["basis"] = "outside"
            controls.update((v, j, q) for q in choices if q != f["destination"])
            links.append(f)
        predicted[v] = links, []
    require(seen == set(group), "every descriptor in the complete block")
    facts.update(helpers=helpers, destinations=destinations)
    return Q["finish"](p, compiled, predicted, facts, controls)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("sources", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
