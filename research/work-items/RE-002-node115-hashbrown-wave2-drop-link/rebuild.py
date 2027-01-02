"""Resolve eleven Wave 2 raw table destructors in the locked SV1 harness."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
J = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-http-retain-link/rebuild.py"))
H, P, Z, S, T, F, digest, fields, read, require = (
    J[k] for k in ("H", "P", "Z", "S", "T", "F", "digest", "fields", "read", "require")
)
W2 = PACKET.parent / "RE-002-node115-thinlto-wave2-census"
SV1 = PACKET.parent / "RE-002-node115-thinlto-std-vendor-census/sv1"
PRIOR = "85c66545713dc0c661723fcea741b3019fa27a585923747f80d8f6cb389a5998"
CENSUS = "0051c4f37b083ab59bf51d1e5ba9fd0e430c565a67ee8c6a9226cf99415f8afc"
ARCHIVE = "466f4a702c5536e88dda7fba08939243acb75ff0df66313f7ff84dbebb7983cf"
LOCK = "96e816e7114a7b693aa570896fdd72edcf5f09924e0a4b8b16064d1b8ceb6557"
MANIFEST = "da9414d3e40ed6533d009486d6507a9300a5ee1e5b4fea8776a9b83788eb7e27"
MAIN = "9c1811750902c333b62b493b59becc341d6d0aea678235867b2c24d684735557"


def prepare(p, args, keep, extra=()):
    prior, src, data = args.registry.read_bytes(), (W2 / "bodies.bin").read_bytes(), (W2 / "census.json").read_bytes()
    require((digest(prior), digest(src), digest(data)) == (PRIOR, ARCHIVE, CENSUS), "pinned wave and prior")
    require([digest((SV1 / f).read_bytes()) for f in ("Cargo.lock", "Cargo.toml", "src/main.rs")] ==
            [LOCK, MANIFEST, MAIN], "locked SV1")
    registry = {w["start"]: w for w in json.loads(prior)["windows"] if w["target"] == "node115"}
    p.rows, p.got_options, compiled, previous = {}, {}, {}, []
    p.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    prefixes = ("thinlto_sv1", "log4rs-", "sysinfo-", "core-", "alloc-") + extra
    paths = sorted(f for f in sorted(args.deps.glob("thinlto_sv1-*.rcgu.o")) if f.name.split(".")[1].startswith(prefixes))
    p.symbols, _ = T["objects"](paths)
    for w in json.loads(data)["records"]:
        if w["bin_name"] != "thinlto_sv1" or w["crate"] != "hashbrown" or not keep(w):
            continue
        v, i, key = w["start"], w["source_offset"], w["source_body_sha256"]
        r = registry[v]
        require(w["end"] == p.frames[v] == r["end"] and w["target_body_sha256"] == r["target_body_sha256"],
                "original range")
        if r["target_body_sha256"] == r["source"]["body_sha256"]:
            previous.append(v)
            continue
        obj, t = p.symbols[w["symbol"]]
        code = obj.get_section(t["st_shndx"]).data()
        refs = fields(obj, t)
        require(r["source"]["body_sha256"] == key == digest(code) and code == src[i:i+len(code)] and
                t["st_size"] == len(code) == w["end"]-v and not t["st_value"] and
                r["id"] == f"node115-w2-thinlto-{v:x}", "no prior partial substitution")
        layout = [(x["offset"], x["kind"], x["addend"], x["width"]) for x in w["relocations"]]
        require(layout == [(j, k, a, 4) for j, k, a, s in refs] and
                all(code[j:j+4] == bytes(4) and (a == -4 or k == 2 and a == -5) for j, k, a, s in refs) and
                J["compatible"](p, code, layout) == [v], "single compatible FDE")
        before = sum(x == y for x, y in zip(code, read(p.text, v, len(code)), strict=True))
        p.rows[v] = dict(r, alternate_id=r["id"], original_equal=before)
        compiled[key] = obj, t, code, refs
    return registry, compiled, dict(baseline_sha256=PRIOR, census=CENSUS, archive=ARCHIVE,
                                    lock=LOCK, excluded=previous, prior_substitutions=[])


def global_slot(p, name):
    elf = p.text.elffile
    names = elf.get_section_by_name(".dynsym")
    addr, = [r["r_offset"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_info_type"] == 6 and names.get_symbol(r["r_info_sym"]).name == name]
    p.imports[name] = addr


def finish(p, compiled, predicted, inputs, options):
    controls = []
    addends = {(v, f["offset"]): f["addend"] for v, (links, _) in predicted.items() for f in links}
    for v, j, dst in sorted(options):
        data = struct.pack("<i", dst-v-j+addends[v, j])
        require(data != read(p.text, v+j, 4), "alternate destination")
        controls.append(dict(va=v, offset=j, other=dst, encoded=data.hex()))
    inputs["controls"] = controls
    result = Z["X"]["score"](p, compiled, predicted, [], inputs)
    linked = result["linked-code.bin"]
    rows = json.loads(result["linked-comparison.json"])["records"]
    require(len(p.rows) == len(rows) and len(linked) == sum(r["end"]-v for v, r in p.rows.items()),
            "all fields placed")
    for r in rows:
        v = int(r["id"].rsplit("-", 1)[1], 16)
        code = bytearray(linked[r["offset"]:r["offset"]+r["length"]])
        native = read(p.text, v, p.frames[v]-v)
        require(code == native, "unmasked complete FDE")
        for j in range(len(code)):
            code[j] ^= 1
            require(code != native, "bit mutation")
            code[j] ^= 1
    print(S["TARGET"], len(rows), "FDEs,", sum(len(r["fields"]) for r in rows), "transfers,",
          len(controls), "wrong destinations and", len(linked), "bit flips rejected")
    return result


def compare(args):
    p = S["Placement"](args.deps)
    registry, compiled, inputs = prepare(p, args, lambda r: "drop..Drop" in r["symbol"])
    require(len(p.rows) == 11 and len(inputs["excluded"]) == 6, "unlinked drop cohort")
    global_slot(p, "close")
    idle = J["archival"](p, registry, J["W20_DROP"], args.wave)
    labels = {w["start"]: w["source_symbol"] for w in json.loads((args.wave / "windows.json").read_bytes())["records"]
              if w["start"] in idle}
    candidates, options, predicted = {}, set(), {}
    for v, row in sorted(p.rows.items()):
        obj, t, code, refs = compiled[row["source"]["body_sha256"]]
        links = []
        for ref in refs:
            j, k, a, s = ref
            if s.name in p.imports:
                require(k == (4 if s.name == "_Unwind_Resume" else 9), "named allocator, close or resume")
                f = F["field"](ref, "import", p.imports[s.name], s.name)
                choices = [p.imports["_rjem_malloc"]]
            else:
                x, y = p.resolve(obj, s)
                sec = x.get_section(y["st_shndx"])
                require(sec.name.startswith(".text."), "callee section")
                if "hyper..client..pool..Idle" in sec.name:
                    raw = sec.data()
                    require(len(raw) == 361 and all(y.name.split("17h", 1)[0] in name for name in labels.values())
                            and not J["compatible"](p, raw, [(i, l, b, 4) for i, l, b, _ in fields(x, y)]),
                            "unmatched local tuple cleanup variant")
                    inputs["rejected"] = dict(size=len(raw), source=digest(raw), substitute=J["W20_DROP"])
                    hits = sorted(idle)
                else:
                    hits = sorted(p.function(obj, s)[2])
                if k == 4:
                    if v in hits:
                        require(hits == [v] and sec.data() == code, "self recursion")
                    if len(hits) > 1:
                        candidates[v] = hits
                    addr = min(hits, key=lambda x: abs(x-v))
                    f = F["field"](ref, "callee", addr, hits)
                    if len(hits) > 1:
                        f["basis"] = "nearest"
                    choices = hits
                else:
                    callee, = hits
                    require(k == 9 and callee not in p.rows, "single indirect callee")
                    f = F["field"](ref, "GOT", p.slot_for(callee), callee)
                    choices = [p.imports["close"]]
            links.append(f)
            options.update((v, j, q) for q in choices if q != f["destination"])
        predicted[v] = links, []
    require(sorted(map(len, candidates.values())) == [2, 4, 4, 7], "four ambiguous cleanups")
    sites = H["outside"](p, {dst for choices in candidates.values() for dst in choices})
    outside = {}
    for v, choices in candidates.items():
        q, parent, target = min((s for s in sites if s[2] in choices), key=lambda s: abs(s[0]-v))
        chosen = min(choices, key=lambda x: abs(x-v))
        require((chosen == target) == (len(choices) != 7), "three supporting and one contrary nearest caller")
        outside[v] = dict(site=q, parent=parent, nearest_user_target=target, nearest_callee=chosen)
    inputs["outside"] = outside
    return finish(p, compiled, predicted, inputs, options)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("wave", type=Path)
    parser.add_argument("deps", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
