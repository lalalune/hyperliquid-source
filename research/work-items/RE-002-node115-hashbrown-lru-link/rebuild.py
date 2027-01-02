"""Resolve both LRU users of hashbrown 0.16.1 from Wave 21."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
W = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-wave21-drop-link/rebuild.py"))
I, Q, J, A, R, B, S, T, F, digest, fields, read, require = (
    W[k] for k in ("I", "Q", "J", "A", "R", "B", "S", "T", "F", "digest", "fields", "read", "require")
)
BASELINE = "28ff468840fd63e7676a52c7ddf06558bda382e928eee09220c11b2cb5d0b0e9"
RAW = b"/hashbrown-0.16.1/src/raw/mod.rs"


def prepare(p, args):
    raw, census, archive = (args.registry.read_bytes(), (args.wave / "windows.json").read_bytes(),
                            (args.wave / "bodies.bin").read_bytes())
    require((digest(raw), digest(census), digest(archive)) == (BASELINE, I["C21"], I["A21"]), "Wave 21 baseline")
    lock = digest((args.wave / "harness/hb16/Cargo.lock").read_bytes())
    require(lock == I["LOCKS"]["hb16"], "hb16 lock")
    reg = {r["start"]: r for r in json.loads(raw)["windows"] if r["target"] == "node115"}
    p.rows, p.got_options, compiled = {}, {}, {}
    prog = "hl_w21_ihb_bin_hb16"
    paths = [f for f in sorted((args.build / "hb16" / I["DEPS"]).glob(prog+"-*.rcgu.o")) if f.read_bytes()[:4] == b"\x7fELF"]
    p.symbols, _ = T["objects"](paths)
    for w in json.loads(census)["records"]:
        if w["crate"] != "lru":
            continue
        v, n, off = w["start"], w["bytes"], w["source_offset"]
        obj, t = p.symbols[w["source_symbol"]]
        r = reg[v]
        code = obj.get_section(t["st_shndx"]).data()
        refs = fields(obj, t)
        layout = [(f["offset"], f["kind"], f["addend"], f["width"]) for f in w["relocations"]]
        require(r["id"] == w["id"] and r["end"] == p.frames[v] == w["end"] == v+n and
                w["harness_program"] == prog and code == archive[off:off+n] and
                digest(code) == w["source_body_sha256"] == r["source"]["body_sha256"] and
                not t["st_value"] and t["st_size"] == len(code) and
                all(code[j:j+4] == bytes(4) for j, k, a, s in refs) and
                layout == [(j, k, a, 4) for j, k, a, s in refs] and J["compatible"](p, code, layout) == [v],
                "single complete layout")
        compiled[digest(code)] = obj, t, code, refs
        p.rows[v] = dict(r, alternate_id=r["id"], original_equal=w["raw_equal_bytes"])
    require(len(compiled) == len(p.rows) == 2, "both LRU functions")
    p.omit, p.starts = set(p.rows), sorted(p.frames)
    A["imports"](p)
    return compiled, dict(census=I["C21"], archive=I["A21"], lock=lock, prior_substitutions=[],
                          baseline_sha256=BASELINE, seed=I["seed"](p), witnesses={})


def empty(p, obj, t):
    sec = obj.get_section(t["st_shndx"])
    j, k, a, s = next(iter(fields(obj, t)))
    require(sec.data() == bytes(32) and (j, k, a) == (0, 1, 0) and len(fields(obj, t)) == 1 and
            obj.get_section(s["st_shndx"]).data() == bytes([255])*16, "empty hash table constant")
    hits = []
    for q, control in p.slots.items():
        off = control-p.base
        if not (p.relro["sh_addr"] <= q <= p.relro["sh_addr"]+p.relro["sh_size"]-32 and
                0 <= off <= len(p.ro)-16 and p.ro[off:off+16] == bytes([255])*16):
            continue
        if read(p.relro, q, 32) == bytes(32) and all(q+j not in p.slots for j in (8, 16, 24)):
            hits.append(q)
    require(len(hits) == 62 and len({p.slots[q] for q in hits}) == 1, "one shared control vector")
    return sorted(hits)

def compare(args):
    p = S["Placement"](args.build)
    compiled, facts = prepare(p, args)
    desc = I["locations"](p)
    labels, _, _ = S["external_refs"](p.text, p.rows, set())
    alternatives, predicted = set(), {}
    for v, r in sorted(p.rows.items()):
        obj, t, code, refs = compiled[r["source"]["body_sha256"]]
        anchor = facts["witnesses"][v] = W["witness"](p, labels, desc, v, RAW)
        links = []
        for ref in refs:
            j, k, a, s = ref
            choices = []
            if s.name in p.imports or "panicking" in s.name:
                f = R["static_link"](p, obj, ref, {})
            elif "GLOBAL_SEED_STORAGE" in s.name:
                x, y = p.resolve(obj, s)
                require(s.name.split("17h")[0] == facts["seed"]["static"].split("17h")[0] and
                        y["st_size"] == 56 and x.get_section(y["st_shndx"])["sh_type"] == "SHT_NOBITS", "foldhash seed")
                f = F["field"](ref, "seed", facts["seed"]["slot"], facts["seed"]["storage"])
            elif k == 9:
                x, y, hits = p.function(obj, s)
                dst, = hits
                require("hash_bytes_long" in y.name, "long byte hash")
                f = F["field"](ref, "GOT", p.slot_for(dst), dst)
            else:
                x, y = p.resolve(obj, s)
                sec = x.get_section(y["st_shndx"])
                require(k == 2 and sec.name.startswith(".data.rel.ro"), "PC-relative data")
                if sec["sh_size"] == 32:
                    choices = empty(p, x, y)
                    addr = min(choices, key=lambda q: abs(q-anchor["descriptor"]))
                    f = F["field"](ref, "empty table", addr, p.slots[addr])
                    facts["empty"] = dict(control=p.slots[addr], candidates=choices, selected=addr)
                else:
                    path, line, col = S["R"]["source_location"](x, y)
                    require(path.endswith(RAW), "specific version")
                    choices = [q for q, tag in desc.items() if tag == (RAW, line, col)]
                    addr = min(choices, key=lambda q: abs(q-anchor["descriptor"]))
                    f = F["field"](ref, "location", addr, R["display"]((RAW, line, col)))
                f["basis"] = "nearest"
            alternatives.update((v, j, q) for q in choices if q != f["destination"])
            links.append(f)
        predicted[v] = links, []
    return Q["finish"](p, compiled, predicted, facts, alternatives)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("wave", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
