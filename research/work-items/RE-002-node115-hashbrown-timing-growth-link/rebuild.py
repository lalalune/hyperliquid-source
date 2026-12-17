"""Compare a TCP timing table specialization, its callback and nine observer destructors."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
H = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-rate-hashes-link/rebuild.py"))
I = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-transport-inserts-link/rebuild.py"))
G, Y, U, S, T, F, digest, read, require = (
    H[k] for k in ("G", "Y", "U", "S", "T", "F", "digest", "read", "require")
)
SOURCE = "a3a15984a907a32958262614714a1eb768d0ae175116b89ccc6008ced5f8a885"
GROWTH_HASHES = {"shared": "47f33eabd2f919a92f35ff96d2c2051be88c97fbc296d0fefdd968921eb1b2fd",
         "fewer_tables": "860838a5e557748baba6b70c18a319578e6c8dcf086993ff467a349bfd16e560"}
HASH = "ea063b83ef23882bc3f35fa9a62089e5c5aa59b826493f6f88c68d927799f434"
FOUNDATION = "RE-001-node115-foundation-bucket-run"
FOUNDATION_STAMPS = ("7230484d86f7fe814198de96276d87864c4480b53f4829927fa1903796eb19ea",
                     "3dd6e93ebed6a049e8e68298b1316109c8d86006abd2e9f96a914750afc69805")
GROW = 0x47649a0


def corroborate(p, path, stamps, facts, compiled):
    raw, db = (path / "placed.bin").read_bytes(), (path / "comparison.json").read_bytes()
    require((digest(raw), digest(db)) == stamps and json.loads(db)["target_sha256"] == S["TARGET"],
            "previous partial evidence")
    facts["previous"] = stamps
    reports = {r["start"]: r for r in json.loads(db)["records"] if r["start"] in p.rows}
    for v, row in p.rows.items():
        if v not in p.reg or v == GROW:
            continue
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
    require(len(facts["prior_substitutions"]) == 3, "three prior partials")


def previous(p, args, facts, compiled):
    corroborate(p, args.prior / H["EARLIER"], (H["PLACED"], H["DETAIL"]), facts, compiled)
    _, blobs = Y["archive"](args, I["TIMING"], I["TIMING_STAMPS"], facts)
    support = json.loads((args.prior / I["TIMING"] / "records.json").read_bytes())["supporting"]
    row, = [r for r in support if r["start"] == GROW]
    src = p.reg[GROW]["source"]
    off, n = src["offset"], src["length"]
    require(row["end"] == p.frames[GROW] and row["target_body_sha256"] == p.rows[GROW]["target_body_sha256"]
            and row["source_offset"] == off and row["source_size"] == n == 1614 and row["comparison"] is None
            and digest(blobs[off:off+n]) == src["body_sha256"] == row["source_body_sha256"], "previous extent")
    facts["prior_substitutions"].append(dict(va=GROW, source=src, target_length=p.frames[GROW]-GROW))
    archive = args.prior / FOUNDATION
    db, blob = [(archive / name).read_bytes() for name in ("records.json", "rebuilt.hex")]
    require((digest(db), digest(blob)) == FOUNDATION_STAMPS and json.loads(db)["target_sha256"] == S["TARGET"],
            "foundation records")
    facts["inputs"][FOUNDATION] = FOUNDATION_STAMPS
    records = {}
    for r in json.loads(db)["records"]:
        v = r["start"]
        if v not in p.rows:
            continue
        original = p.reg[v].get("prior_candidate", p.reg[v])["source"]
        key = p.rows[v]["source"]["body_sha256"]
        code, refs = compiled[key][2:]
        off = r["source_offset"]
        require(r["dependency"] == p.rows[v]["dependency"] == "rust-core" and r["method"] == "observer cleanup"
                and r["end"] == p.frames[v] == v+144 and r["target_body_sha256"] == p.rows[v]["target_body_sha256"]
                and off == original["offset"] and bytes.fromhex(blob.decode())[off:off+144] == code
                and r["source_body_sha256"] == original["body_sha256"] == key, "original cleanup")
        require([(q["offset"], q["kind"], q["addend"]) for q in r["relocations"]] ==
                [(j, k, a) for j, k, a, _ in refs], "cleanup layout")
        records[v] = r["symbol"]
    require(len(records) == 6, "six observer placements")
    facts["previous_symbols"] = records


def stream_helpers(p, allocator):
    # These are outside the measured set. Recognize both forms by stream and
    # registration offsets, call shapes and independent allocator destinations.
    templates = {182: ([39, 138], [58, 71, 125, 145, 168], [58, 125, 168], 71),
                 369: ([45, 53, 70, 88, 292, 344], [108, 117, 137, 157, 170, 237, 246, 271, 311, 331, 357, 363],
                       [108, 137, 157, 237, 271, 311, 331], 170)}
    helpers = {}
    for n, (calls, slots, free, registration) in templates.items():
        for q in sorted(p.by_length[n]):
            if q in p.rows:
                continue
            direct, indirect = p.inspect(q)[:2]
            if [j for j, _ in direct] != calls or [j for j, _ in indirect] != slots:
                continue
            got = dict(indirect)
            code = read(p.text, q, n)
            asm = [i.op_str for i in p.md.disasm(code, q)]
            if not (any("[rdi + 0x48]" in x for x in asm) and any("[rbx + 0x18]" in x for x in asm)):
                continue
            if not all(got[j] == allocator for j in free):
                continue
            helpers[q] = dict(length=n, sha256=digest(code), registration=got[registration], allocator=got[free[0]])
    require(len(helpers) == 10 and len({r["registration"] for r in helpers.values()}) == 1,
            "independent stream helper family")
    return helpers


def nearest(v, options):
    a, b, *_ = sorted(options, key=lambda q: abs(q-v))
    require(abs(a-v) < abs(b-v), "unique closest placement")
    return a


def resolve_func(p, obj, s):
    x, y = p.resolve(obj, s)
    f, = [m for m in x.get_section_by_name(".symtab").iter_symbols()
          if m["st_info"]["type"] == "STT_FUNC" and m["st_shndx"] == y["st_shndx"]]
    return x, f


def compare(args):
    p = S["Placement"](args.build)
    facts = U["registry"](p, args)
    p.alloc_error = U["anchor"](p, "alloc::alloc::handle_alloc_error")
    require(digest((PACKET / "timing.rs").read_bytes()) == SOURCE, "probe")
    facts.update(source_sha256=SOURCE, growth_hashes=GROWTH_HASHES, tcp=G["TCP"], inserts=HASH)
    for mode in ("fewer_tables", "shared"):
        path = args.build / mode
        Y["objects"](p, path, "timing", "timing")
        obj, t = p.symbols["_ZN9hashbrown3raw21RawTable$LT$T$C$A$GT$14reserve_rehash17h1afd4a7b659c2346E"]
        print(mode, digest((path / obj.filename).read_bytes()), obj.filename)
        growth, starts = G["section"](p, obj, t)
        require(digest(growth[2]) == GROWTH_HASHES[mode], "complete growth section " + mode)
        if mode == "fewer_tables":
            require(len(growth[2]) == 2865 and GROW not in starts, "reduced specialization count")
            facts["reduced"] = dict(length=len(growth[2]), sha256=digest(growth[2]), candidates=starts)
    require(starts == [GROW] and len(growth[2]) == 2811, "unique growth specialization")
    G["register"](p, GROW, growth, facts)
    obj, t = resolve_func(p, growth[0], next(f[3] for f in growth[3] if f[0] == 936))
    callback, candidates = G["section"](p, obj, t)
    fn = nearest(GROW, candidates)
    require("FnOnce" in t.name and len(callback[2]) == 9 and len(candidates) == 2, "drop adapter")
    G["register"](p, fn, callback, facts, identifier=f"node115-timing-growth-{fn:x}", dependency="rust-core")
    obj, t = resolve_func(p, callback[0], callback[3][0][3])
    cleanup, places = G["section"](p, obj, t)
    require("drop_in_place" in t.name and "Timing" in t.name and len(places) == 9 and len(cleanup[2]) == 144,
            "all cleanup copies")
    for v in places:
        identifier = None if v in p.reg else f"node115-timing-growth-{v:x}"
        G["register"](p, v, cleanup, facts, identifier=identifier, dependency="rust-core")
    compiled = {digest(g[2]): g for g in (growth, callback, cleanup)}
    previous(p, args, facts, compiled)
    U["outside"](p)
    alloc, role, name = Y["options"](p, cleanup[0], cleanup[3][0], {})
    require(role == "import" and name == "_rjem_sdallocx" and len(alloc) == 1, "allocator import")
    facts.update(anonymous=Y["anchors"](p), helpers=stream_helpers(p, alloc[0]))
    reserves = G["peer"](p, "tcp-keys", G["TCP"], lambda v, r: "reserve_rehash" in r["symbol"])
    common = set.intersection(*({f["destination"] for f in r["fields"] if f["role"] == "callee"}
                                for r in reserves.values()))
    key, = G["peer"](p, "transport-inserts", HASH, lambda v, r: r["length"] == 376).items()
    require(len(reserves) == 2 and len(common) == 3, "independent guards")
    facts.update(common=sorted(common), hash=key[0])
    controls, predicted = set(), {}
    for v, row in sorted(p.rows.items()):
        obj, _, code, refs = compiled[row["source"]["body_sha256"]]
        links = []
        for ref in refs:
            j, k, a, s = ref
            if len(code) == 144 and j in (86, 108, 126):
                x, y = p.resolve(obj, s)
                sec = x.get_section(y["st_shndx"])
                require("DailyLiner" in sec.name and len(sec.data()) == 469, "different stream specialization")
                opts, role = sorted(facts["helpers"]), "callee"
                support = dict(candidates=opts, compiler=digest(sec.data()), length=len(sec.data()), name=sec.name.rsplit("17h", 1)[0])
            else:
                opts, role, support = Y["options"](p, obj, ref, facts["anonymous"])
            if len(opts) == 1:
                dst, = opts
            elif v == GROW and j != 936:
                dst, = common.intersection(opts)
            else:
                dst = nearest(v, opts)
            f = F["field"](ref, role, dst, support)
            if len(opts) > 1:
                f["basis"] = "outside" if v == GROW and j != 936 else "nearest compatible FDE"
            controls.update((v, j, q) for q in opts if q != dst)
            if v == GROW and j in (604, 993):
                require(dst == key[0] and support["compiler"] == key[1]["unlinked_sha256"], "independent hash")
            if v in places and j in (24, 49, 74):
                require(all(dst == h["allocator"] for h in facts["helpers"].values()), "allocator")
            links.append(f)
        predicted[v] = links, []
    require(len(predicted[GROW][0]) == 20 and predicted[fn][0][0]["destination"] == 0x47637b0,
            "complete growth and adapter")
    return G["finish"](p, compiled, predicted, facts, controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
