"""Place indistinguishable Wave 13 IndexMapCore insertion variants."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
K = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-wave21-core-link/rebuild.py"))
W, Q, J, R, S, T, F, digest, fields, read, require = (
    K[k] for k in ("W", "Q", "J", "R", "S", "T", "F", "digest", "fields", "read", "require")
)
BASE = "7f428a7edbda5d8fe3f940cf3f64d025338df61ff36ea4a7a51479a14f04eb57"
WAVE = PACKET.parent / "RE-002-node115-wave13-monomorph-census"
CENSUS = "efe4db24f7e37ddce9fd75f49ab721e573148c01dec48187befdeec626aacfb5"
ARCHIVE = "86b501e3627aefbdc31d6c3d71ac03c15b1e449e88238b7de2274e7b47df1a58"
LOCK = "cca454b2a08c3d3834df8a5aacc2fb6d370915ba9524571bd30f152a57e2db71"
LANE = "w13"
PROG = "hl_w13_mono"


def source(p, args):
    baseline = args.registry.read_bytes()
    census = (WAVE / "census.json").read_bytes()
    archive = (WAVE / "bodies.bin").read_bytes()
    require((digest(baseline), digest(census), digest(archive), digest((WAVE / "harness/Cargo.lock").read_bytes()))
            == (BASE, CENSUS, ARCHIVE, LOCK), "original registry, census, compiler bytes and public harness")
    reg = {r["start"]: r for r in json.loads(baseline)["windows"] if r["target"] == "node115"}
    p.md = W["capstone"].Cs(W["capstone"].CS_ARCH_X86, W["capstone"].CS_MODE_64)
    p.rows, p.got_options = {}, {}
    W["A"]["imports"](p)
    data = args.build / LANE / W["I"]["DEPS"]
    prefixes = (PROG, "core-", "alloc-", "indexmap-", "hashbrown-", "serde_json-", "foldhash-")
    paths = sorted(f for f in sorted(data.glob(PROG+"_bin-*.rcgu.o")) if f.name.split(".")[1].startswith(prefixes)
                   and f.read_bytes()[:4] == b"\x7fELF")
    p.symbols, _ = T["objects"](paths)
    names = {T["report_name"](name): (o, t) for name, (o, t) in p.symbols.items() if t["st_info"]["type"] == "STT_FUNC"}
    compiled, excluded = {}, []
    for w in json.loads(census)["windows"]:
        if w["crate"] != "indexmap":
            continue
        v, n, key = w["start"], w["bytes"], w["source_body_sha256"]
        r = reg[v]
        require(r["id"] == w["id"] and r["end"] == w["end"] == p.frames[v] == v+n and
                r["target_body_sha256"] == digest(read(p.text, v, n)), "target FDE")
        if r["source"]["body_sha256"] == r["target_body_sha256"]:
            excluded.append(v)
            continue
        obj, t = names[w["source_symbol"]]
        code = obj.get_section(t["st_shndx"]).data()
        off = w["source_body_offset"]
        require(digest(code) == key == r["source"]["body_sha256"] and code == archive[off:off+n] and
                t["st_size"] == n and not t["st_value"], "original unlinked function")
        refs = fields(obj, t)
        layout = [(q["offset"], q["type"], q["addend"], q["width"]) for q in w["relocations"]]
        require(layout == [(j, k, a, 4) for j, k, a, _ in refs] and
                all(code[j:j+4] == bytes(4) for j, k, a, _ in refs) and v in J["compatible"](p, code, layout),
                "original relocation layout")
        compiled[key] = obj, t, code, refs
        p.rows[v] = dict(r, alternate_id=r["id"], original_equal=w["raw_equal_bytes"])
    p.omit = set(p.rows)
    facts = dict(baseline_sha256=BASE, census=CENSUS, archive=ARCHIVE, lock=LOCK, prior_substitutions=[],
                 excluded=excluded)
    return compiled, facts

def compare(args):
    p = S["Placement"](args.build)
    compiled, facts = source(p, args)
    require(len(p.rows) == 5 and len(facts["excluded"]) == 17, "remaining Wave 13 insertions")
    (key, (obj, sym, code, refs)), = compiled.items()
    roles = K["helpers"](p, obj, refs)
    runs, tables = K["outside_runs"](p, {key: roles})
    require([len(r["events"]) for r in runs] == [32, 27, 32], "both outside sets and incomplete middle run")
    first, second, third = [r["events"] for r in runs]
    available = {e["grow"]+8 for e in first.values()} - {e["grow"]+8 for e in second.values()}
    slots = sorted(available)
    require(len(slots) == len(p.rows) and available <= {e["reserve"] for e in third.values()},
            "five unused growth slots")
    require(len({p.got[q-8] for q in slots}) == len({p.got[q] for q in slots}) == 1, "identical helper addresses")
    mapping = K["markers"](facts)
    widths = {q: K["confirm_width"](p, q-8, K["width"](p, code)) for q in slots}
    require(all(p.got[q-8] in roles[K["GROW"]]["candidates"] for q in slots), "compiled growth helpers")
    table = tables[runs[1]["cluster"]]
    predicted, controls, plans = {}, set(), {}
    for v, r in sorted(p.rows.items()):
        links, pending = [], {}
        for ref in refs:
            j, k, a, s = ref
            if s.name in p.imports or "panicking" in s.name:
                f = R["static_link"](p, obj, ref, {})
            elif k == 2:
                f = K["location"](p, obj, ref, table, mapping)
            else:
                role, = [n for n, h in roles.items() if h["offset"] == j]
                if role in (K["GROW"], K["REHASH"]):
                    pending[role] = ref
                    continue
                dst = runs[1]["reserves"][K["RESERVES"].index(role)]
                choices = roles[role]["candidates"]
                require(dst in choices, "matching outside reserve")
                f = F["field"](ref, role, dst, roles[role]["sha256"])
                f["basis"] = "outside"
                controls.update((v, j, q) for q in choices if q != dst)
            links.append(f)
        require(len(pending) == 2, "two open slot fields")
        trial = bytearray(code)
        for f in links:
            j = f["offset"]
            struct.pack_into("<i", trial, j, f["destination"]+f["addend"]-v-j)
        attempts = []
        for a in slots:
            for b in slots:
                for role, dst in ((K["GROW"], a-8), (K["REHASH"], b)):
                    j, k, add, _ = pending[role]
                    struct.pack_into("<i", trial, j, dst+add-v-j)
                attempts.append(dict(grow=a-8, reserve=b, sha256=digest(trial)))
        match, = [t for t in attempts if t["sha256"] == r["target_body_sha256"]]
        plans[v] = dict(**match, alternatives=attempts)
        for role, dst in ((K["GROW"], match["grow"]), (K["REHASH"], match["reserve"])):
            f = F["field"](pending[role], role, dst, roles[role]["sha256"])
            f["basis"] = "folded trial"
            links.append(f)
            options = [q-8 if role == K["GROW"] else q for q in slots]
            controls.update((v, f["offset"], q) for q in options if q != dst)
        predicted[v] = sorted(links, key=lambda f: f["offset"]), []
    require({z["grow"]+8 for z in plans.values()} == available and
            len({z["reserve"] for z in plans.values()}) == 1, "distinct grow slots and shared rehash slot")
    facts.update(plans=plans, runs=runs, roles=roles, widths=widths)
    return Q["finish"](p, compiled, predicted, facts, controls)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
