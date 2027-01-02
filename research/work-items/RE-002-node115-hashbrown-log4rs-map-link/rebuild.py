"""Match insert and reserve pairs from the log4rs 1.3.0 codegen units."""
import argparse
import json
from pathlib import Path
import runpy

PACKET = Path(__file__).resolve().parent
Q = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-wave2-drop-link/rebuild.py"))
A = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-alloy-link/rebuild.py"))
R, B = A["R"], A["H"]
J, S, T, F, digest, fields, read, require = (
    Q[k] for k in ("J", "S", "T", "F", "digest", "fields", "read", "require")
)
W6 = PACKET.parent / "RE-002-node115-rust-vendor-wave6-census"
BIN = "w6_log4rs_chrono_hyper16"
CENSUS = "ddd2349f0fb3032c59eaa9bf945ecc075bdef335e273dc5bf72a75940d999f81"
ARCHIVE = "e20e8d7cc8dec390943876cd14f34ab8a83faa695f975d0e18b27e6de4a3442f"
MANIFEST = "b62aec2168f71e1ef30b3cdc50dacae1ca5182f3073eb42bde3a2242ef0cc84d"
LOCK = "e57a3bd96e81dde29ff5ed13e0d9ce41f0a77c29d9bcb9fcbc35ad4dbb775c82"
MAIN = "afc86501e2d26f9d43e0bc9af7f71a801f41f41290fce96387e8f4b7806c4710"


def prepare(p, args):
    registry, inserts, facts = Q["prepare"](p, args, lambda r: "6insert17h" in r["symbol"]
                                            and ".log4rs-" in r["cgu"])
    require(len(inserts) == 3, "three insert bodies")
    original = {}
    for key, (obj, t, code, refs) in inserts.items():
        ref, = [s for j, k, a, s in refs if "reserve_rehash" in s.name]
        o, y = p.resolve(obj, ref)
        body = o.get_section(y["st_shndx"]).data()
        hits = J["compatible"](p, body, [(j, k, a, 4) for j, k, a, s in fields(o, y)])
        original[key] = dict(insert=t.name, reserve=ref.name, source=digest(body), length=len(body), hits=hits)
    require(sorted((x["length"], len(x["hits"])) for x in original.values()) ==
            [(1266, 1), (1384, 0), (1947, 0)], "SV1 nested controls")

    data = (W6 / "census.json").read_bytes()
    source = (W6 / "bodies.bin").read_bytes()
    require(digest(data) == CENSUS and digest(source) == ARCHIVE and
            [digest((W6 / BIN / name).read_bytes()) for name in ("Cargo.lock", "Cargo.toml", "src/main.rs")] ==
            [LOCK, MANIFEST, MAIN], "Wave 6 inputs")
    names = ("w6_log4rs", "hashbrown-", "log4rs-", "core-", "alloc-")
    paths = [f for f in sorted(args.wave6.glob(BIN+"-*.rcgu.o")) if f.name.split(".")[1].startswith(names)]
    p.symbols, _ = T["objects"](paths)
    archived = {}
    for r in json.loads(data)["records"]:
        if r["crate"] != "hashbrown" or r["build"] != BIN:
            continue
        key, v, i = r["source_body_sha256"], r["start"], r["source_offset"]
        row = registry[v]
        require(row["end"] == r["end"] == p.frames[v] and key == row["source"]["body_sha256"] and
                row["target_body_sha256"] == r["target_body_sha256"] and "reserve_rehash" in r["symbol"] and
                row["id"] == f"node115-rust-vendor-w6-vendored-crates-{v:x}", "unchanged independent reserve")
        raw = source[i:i+r["end"]-v]
        require(digest(raw) == key, "Wave 6 source body")
        archived[key] = r
        p.rows[v] = dict(row, alternate_id=row["id"],
                         original_equal=sum(x == y for x, y in zip(raw, read(p.text, v, len(raw)), strict=True)))
    compiled = {}
    for name, (obj, t) in sorted(p.symbols.items()):
        if ".log4rs-" not in obj.filename or "hashbrown" not in name or t["st_info"]["type"] != "STT_FUNC":
            continue
        code = obj.get_section(t["st_shndx"]).data()
        key = digest(code)
        if key not in archived and key not in inserts:
            continue
        refs = fields(obj, t)
        layout = [(j, k, a, 4) for j, k, a, s in refs]
        if key in archived:
            r = archived[key]
            require(layout == [(x["offset"], x["kind"], x["addend"], x["width"]) for x in r["relocations"]] and
                    J["compatible"](p, code, layout) == [r["start"]], "original reserve layout and unique match")
        else:
            require(layout == [(j, k, a, 4) for j, k, a, s in inserts[key][3]] and
                    code == inserts[key][2] and "6insert17h" in name, "unchanged insertion")
        require(not t["st_value"] and len(code) == t["st_size"] and key not in compiled and
                all(code[j:j+4] == bytes(4) for j, k, a, s in refs), "full section")
        compiled[key] = obj, t, code, refs
    require(len(compiled) == len(p.rows) == 6, "three coherent pairs")
    facts.update(wave6=dict(census=CENSUS, archive=ARCHIVE, lock=LOCK), sv1=original,
                 reserve_origins={k: dict(symbol=w["symbol"], versions=w["candidate_versions"])
                                  for k, w in archived.items()})
    p.alloc_error, = [v for v, r in registry.items() if r["label"] == "alloc::alloc::handle_alloc_error"]
    row = registry[p.alloc_error]
    require(p.frames[p.alloc_error] == row["end"] == p.alloc_error+19 and
            row["source"]["body_sha256"] == row["target_body_sha256"] ==
            digest(read(p.text, p.alloc_error, 19)), "allocation failure anchor")
    Q["global_slot"](p, "bcmp")
    A["imports"](p)
    p.omit = set(p.rows)
    facts["panic"] = A["panic"](p, compiled)
    return compiled, facts


def compare(args):
    p = S["Placement"](args.deps)
    compiled, facts = prepare(p, args)
    predicted, pairs, guards, aliases, alternatives = {}, {}, {}, {}, set()
    for v, row in sorted(p.rows.items()):
        key = row["source"]["body_sha256"]
        obj, t, code, refs = compiled[key]
        links = []
        for ref in refs:
            j, k, a, s = ref
            choices = []
            if s.name in p.imports or "panicking" in s.name or "18handle_alloc_error" in s.name:
                field = R["static_link"](p, obj, ref, {})
                choices = [p.imports["_rjem_calloc"]]
            elif k == 9:
                x, y, hits = p.function(obj, s)
                reserve, = hits
                require(reserve in p.rows and "reserve_rehash" in y.name and key in facts["sv1"] and
                        y.name == compiled[p.rows[reserve]["source"]["body_sha256"]][1].name, "direct pair")
                field = F["field"](ref, "reserve", p.slot_for(reserve), reserve)
                pairs[v] = reserve
                choices = [p.slot_for(q) for q in facts["sv1"][key]["hits"]]
                choices.extend(p.slot_for(q) for q in p.rows if "reserve_rehash" in p.rows[q]["label"])
            elif k == 2 and a == -5:
                addr, proof = B["shuffle"](p, obj, ref, code)
                field = F["field"](ref, "shuffle", addr, proof["value"])
                aliases[v] = proof
                choices = proof["options"]
            else:
                owner, sym = p.resolve(obj, s)
                sec = owner.get_section(sym["st_shndx"])
                if sec.name.startswith(".text."):
                    _, _, choices = p.function(obj, s)
                    n = len(sec.data())
                    addr = min(choices, key=lambda q: abs(q-v))
                    field = F["field"](ref, "callee", addr, dict(size=n, options=sorted(choices)))
                    field["basis"] = "nearest"
                    if n in (21, 81, 182):
                        guards[n] = (sym["st_shndx"], addr)
                    require(n in (21, 45, 81, 182, 362, 363), "known local helper")
                elif sec.name.startswith(".data.rel.ro"):
                    field = F["field"](ref, "location", facts["panic"]["descriptor"], facts["panic"]["path"])
                else:
                    value, choices = p.literal(owner, sym)
                    if value == R["OVERFLOW"]:
                        require(len(choices) == 7, "overflow aliases")
                        field = F["field"](ref, "message", facts["panic"]["literal"], value.decode())
                    else:
                        require(value == bytes([128])*16, "control group")
                        addr, = choices
                        field = F["field"](ref, "literal", addr, value.hex())
            links.append(field)
            alternatives.update((v, j, dst) for dst in choices if dst != field["destination"])
        predicted[v] = links, []
    require(len(pairs) == len(set(pairs.values())) == len(aliases) == 3 and
            set(pairs) == set(aliases) and set(pairs) | set(pairs.values()) == set(p.rows), "bijection")
    for insert, reserve in pairs.items():
        def hashes(va):
            return [f["destination"] for f in predicted[va][0] if "8hash_one17h" in f["name"]]
        require(hashes(insert)*2 == hashes(reserve), "caller and reserve hashes agree")
    (i, x), (j, y), (k, z) = (guards[n] for n in (21, 182, 81))
    require(i < j < k and x+32 == y and y+192 == z, "same ordered, aligned cleanup sections")
    facts.update(pairs=pairs, guards=guards, aliases=aliases)
    return Q["finish"](p, compiled, predicted, facts, alternatives)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("deps", type=Path)
    parser.add_argument("wave6", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
