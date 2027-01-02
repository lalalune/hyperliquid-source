"""Place the Wave 12, BTree layouts, Wave 20 and accumulator insertion splits."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
N = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-residual-cleanup-splits-link/rebuild.py"))
M, D, G, Y, S, T, F, digest, read, require = (
    N[k] for k in ("M", "D", "G", "Y", "S", "T", "F", "digest", "read", "require")
)
COLL = "RE-002-node115-collections-monomorph-census"
BTL = "RE-002-node115-btree-layout-census"
W20 = "RE-002-node115-wave20-sysroot-mono-census"
ACC = "RE-001-node115-foundation-accumulator"
PEER = "RE-002-node115-collections-peer-relocations"
STAMPS = {
    COLL: ("5b2ec6bb0c153c0be89767b206958a0a217da71a18e18792f6ef63873936ac4b",
           "f3cce112fef1718f28f0ca6de350dc725bb73dab5dd015a83adae54af6c4d159"),
    BTL: ("c2647652949b354258010daf49a6475e9fb0050e0ef5613cfb01cde769e25896",
          "81c679edbe4ab510339ddb57448d9164df3032903412e25191b5acf9b494b89f"),
    W20: ("b799fa86cbff9550b214658514f1a2268812603a9e58362b1758470e1b551abe",
          "3d8ce55d4dff59d7ce2bd0da39d00af21a992f440c7f1b8db0d5d0f04185b1c0"),
    ACC: ("66eea587a6450b40d497efd97e85e6a0dd588be9ae01800ceaeec35e7410e2f4",
          "42f54c744f510d2b013d962bcc6cf52a0e962748a729f4a95f4307094f25262d"),
}
PRIOR = ("69e5f4e0dd353b431347154f9c854c753c94b1e9e3584a5c4e167eb1efb369b2",
         "6d9ade9d378fb4931366fb9277ce05154a7aed10bb938474cd2c68cfa0baf626",
         "4f7f7d074c65d771a9d03dd4adc891958194ad6b39ccf6daae5523ca8e85627a",
         "37a0e04628acaca5f393868161247ef64567569c6c770217932ed1c4f998453b")
LAYOUT = "3c205fb622c477b587aa710254324cb2c7177e06036f85dbb56cf959bf9fb7d9"
NEGATIVES = {"fe0405cfa271bf1ef03cd07914035f8bc46fcd5b3ff57e96c41159075bd2edcc",
             "a237c125e36b052afb8b586830dd19e29cb0186f4947fa091a2565f1a2ea7291",
             "dbf8d10bfe6077a3f95c36d9298eb37e7bf365dc0ca905adc3e7af7ef7b2732c"}


def census(p, args):
    pointers = (args.prior / PEER / "previous.json").read_bytes()
    require(digest(pointers) == PRIOR[3], "previous archive")
    previous = json.loads(pointers)
    inputs = defaultdict(list)
    for name, prefix in ((COLL, "coll-w12"), (BTL, "btl"), (W20, "w20-sysroot-mono"),
                         (ACC, "foundation-accumulator")):
        files = ("records.json", "rebuilt.hex") if name == ACC else (
            "windows.json" if name == W20 else "census.json", "bodies.bin")
        data, raw = [(args.prior / name / fn).read_bytes() for fn in files]
        require((digest(data), digest(raw)) == STAMPS[name], "original census")
        db = json.loads(data)
        if name == ACC:
            raw = bytes.fromhex(raw.decode())
        target = db["target_sha256"] if name in (COLL, ACC) else (
            db["target_binary"] if name == W20 else db["target"])["sha256"]
        require(target == S["TARGET"], "same executable")
        if name == W20:
            native = {r["start"]: r for r in db["windows"]}
        for r in db["windows" if name == COLL else "records"]:
            v = r["start"]
            reg = p.reg.get(v)
            if not reg or not reg["id"].startswith("node115-" + prefix + "-") or (
                    reg["source"]["body_sha256"] == reg["target_body_sha256"]):
                continue
            symbol = r["source_symbol"] if name == COLL else r["symbol"]
            if "insert_recursing" not in symbol:
                continue
            require((name != W20 or r["build"] == "cg16") and (name != ACC or r["units"] == 16),
                    "selected compiler profile")
            target = (native[v] if name == W20 else r)["target_body_sha256"]
            require(p.frames[v] == r["end"] == reg["end"] and reg["target_body_sha256"] == target and
                    reg["dependency"] == "rust-alloc", "same target FDE")
            key = r["source_body_sha256"]
            if reg["source"]["body_sha256"] != key:
                pointer = reg["prior_candidate"]
                index, = pointer["pointer"]
                reg = previous[index]
                require(pointer["path"] == f"research/work-items/{PEER}/previous.json" and
                        reg["id"] == p.reg[v]["id"] and reg["target_body_sha256"] == target, "peer pointer")
            off = r["source_body_offset"] if name == COLL else r["source_offset"]
            code = raw[off:off+r["end"]-v]
            require(digest(code) == key == reg["source"]["body_sha256"] and off == reg["source"]["offset"],
                    "original source")
            relocations = [(f["offset"], f.get("kind", f.get("type")), f["addend"], f.get("width", 4))
                           for f in r["relocations"]]
            inputs[name].append((v, symbol, key, off, code, relocations))
    require([len(inputs[k]) for k in STAMPS] == [6, 7, 2, 1], "remaining splits")
    return inputs


def corroborate(p, path, stamps, facts, compiled):
    raw, db = (path / "placed.bin").read_bytes(), (path / "comparison.json").read_bytes()
    rejected = (path / "rejected.bin").read_bytes()
    require((digest(raw), digest(db), digest(rejected)) == stamps[:3] and json.loads(db)["target_sha256"] == S["TARGET"],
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
        i = r["rejected_offset"]
        require(rejected[i:i+len(code)] == trial, "rejected peer trial")
        require(r["id"] == row["id"] and r["unlinked_sha256"] == key and
                r["before_raw_equal_bytes"] == row["original_equal"] and r["trial_sha256"] == digest(trial) and
                r["source_body_sha256"] == prior["body_sha256"] == digest(placed) and
                off == prior["offset"] and placed == raw[off:off+len(code)], "prior and rejected operands")
        for tag, data in (("raw", placed), ("trial", trial)):
            require(r[tag+"_difference_offsets"] == [j for j, b in enumerate(data) if b != native[j]],
                    "previous mismatch positions")
        facts["prior_substitutions"].append(r)
    require(len(facts["prior_substitutions"]) == 6, "six previous partials")


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    table = D["locations"](p)
    inputs = census(p, args)
    require(digest((PACKET / "node_layout.rs").read_bytes()) == LAYOUT, "layout probe")
    facts.update(inputs=STAMPS, layout_source=LAYOUT, layout_controls=[])
    deps = args.build / "x86_64-unknown-linux-gnu/release/deps"
    bins = list(sorted(deps.glob("hl_w12_coll_bin-*.rcgu.o")))
    std = ("std-", "alloc-", "core-")
    support = [x for x in bins if x.name.split(".")[1].startswith(std)]
    compact = list(sorted((args.build / "layout").glob("node_layout.node_layout*.rcgu.o")))
    wave12 = [x for x in bins if x.name.split(".")[1].startswith("hl_w12_")]
    order = [x for x in sorted(args.acc.glob("driver.*rcgu.o")) if x.name.split(".")[1].startswith(
        (*std, "observer", "measured", "metric", "streams"))]
    compiled, predicted, controls = {}, {}, set()
    for names, files in (((COLL,), wave12 + support), ((BTL, W20), compact + support), ((ACC,), order)):
        p.symbols, _ = T["objects"](sorted(files))
        groups = defaultdict(list)
        chosen = [r for name in names for r in inputs[name]]
        hashes = {r[2] for r in chosen}
        for obj, t in p.symbols.values():
            if "16insert_recursing" not in t.name or t["st_info"]["type"] != "STT_FUNC":
                continue
            key = digest(obj.get_section(t["st_shndx"]).data())
            if key in hashes:
                groups[key].append(G["section"](p, obj, t))
            elif BTL in names and key in NEGATIVES and obj.filename.startswith("node_layout."):
                group, hits = G["section"](p, obj, t)
                same_size = [v for v, _, _, _, code, _ in chosen if len(code) == len(group[2])]
                require(same_size and set(same_size).isdisjoint(hits), "same-length layout fails")
                facts["layout_controls"].append(dict(sha256=key, symbol=t.name, length=len(group[2]),
                                                      rejected=same_size, other_candidates=hits))
        for v, symbol, key, off, code, layout in chosen:
            group, hits = sorted(groups[key], key=lambda pair: pair[0][1].name)[0]
            require(v in hits and code == group[2] and layout == [(j, k, a, 4) for j, k, a, s in group[3]],
                    "source bytes, relocation map and compatible start")
            G["register"](p, v, group, facts)
            facts["sources"][v].update(name=T["report_name"](group[1].name), candidates=hits,
                                        original_offset=off, original_symbol=symbol)
            compiled[key] = group
            predicted[v] = N["search"](p, v, group, table, facts, controls)
    facts["layout_controls"].sort(key=lambda r: r["sha256"])
    require(len(facts["layout_controls"]) == 3 and {r["sha256"] for r in facts["layout_controls"]} == NEGATIVES
            and len(compiled) == 9 and len(p.rows) == 16, "all cases")
    corroborate(p, args.prior / PEER, PRIOR, facts, compiled)
    return G["finish"](p, compiled, predicted, facts, controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("acc", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
