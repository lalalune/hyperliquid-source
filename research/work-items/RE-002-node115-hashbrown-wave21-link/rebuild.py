"""Reconcile both vendored hashbrown versions with their external location references."""
import argparse
from bisect import bisect_right
import json
from pathlib import Path
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
Q = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-wave2-drop-link/rebuild.py"))
A = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-alloy-link/rebuild.py"))
R, B = A["R"], A["H"]
J, S, T, F, digest, fields, read, require = (
    Q[k] for k in ("J", "S", "T", "F", "digest", "fields", "read", "require")
)
W13 = PACKET.parent / "RE-002-node115-wave13-monomorph-census"
C13 = "efe4db24f7e37ddce9fd75f49ab721e573148c01dec48187befdeec626aacfb5"
A13 = "86b501e3627aefbdc31d6c3d71ac03c15b1e449e88238b7de2274e7b47df1a58"
C21 = "162699d3d4315374b8d3f1f2e5b0f65227c3f19f0acfd8beef3d9ad14206a916"
A21 = "cb2c912428f81516cdfdb483c7d1eae3e53f742672ce4820eb20a7823ecd5e69"
SEED = "757913f19e4d4d5d50df2c059a746ac193cf918d84e52841a786268d38746541"
LOCKS = {"hb16": "c546dbbcf570269181e4e831a0ef14f8cf4c5758939b9f5fcee5751c2c02404b",
         "im_large": "2005bbd869d9b2641de3ec399622ee285a194567bee0f0e49586242d2301b037",
         "mix": "3cc6c587aa2eef79a4036a2e8b91001a8fbaabb570f2009b279a71f7ef0da886",
         "w13": "cca454b2a08c3d3834df8a5aacc2fb6d370915ba9524571bd30f152a57e2db71"}
DEPS = "x86_64-unknown-linux-gnu/release/deps"
IDX = b"/indexmap-2.7.1/src/map/core.rs"
PATHS = {f"/hashbrown-{ver}/src/raw/mod.rs".encode(): f"/z_vendor/hashbrown-{ver}/src/raw/mod.rs".encode()
         for ver in ("0.15.2", "0.16.1")}
PATHS[IDX] = b"/z_vendor/indexmap/src/map/core.rs"


def hashbrown_source(p, args):
    reg = args.registry.read_bytes()
    require(digest(reg) == Q["PRIOR"], "prior registry")
    registry = {r["start"]: r for r in json.loads(reg)["windows"] if r["target"] == "node115"}
    p.rows, p.got_options = {}, {}
    p.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    A["imports"](p)
    p.alloc_error, = [v for v, r in registry.items() if r["label"] == "alloc::alloc::handle_alloc_error"]
    row = registry[p.alloc_error]
    require(row["source"]["body_sha256"] == row["target_body_sha256"] ==
            digest(read(p.text, p.alloc_error, 19)) and row["end"] == p.frames[p.alloc_error] == p.alloc_error+19,
            "outside allocation failure")
    evidence = dict(baseline_sha256=Q["PRIOR"], source_archives=[A13, A21], census=[C13, C21],
                    locks=LOCKS, excluded=[], originals={}, prior_substitutions=[])
    lanes, by_va = {}, {}
    for folder, name, mr, ar, index in [(W13, "census.json", C13, A13, "windows"),
                                         (args.wave, "windows.json", C21, A21, "records")]:
        raw, items = (folder / "bodies.bin").read_bytes(), (folder / name).read_bytes()
        require((digest(items), digest(raw)) == (mr, ar), "pinned census")
        for w in json.loads(items)[index]:
            if w["crate"] != "hashbrown":
                continue
            v, key = w["start"], w["source_body_sha256"]
            r = registry[v]
            require(r["id"] == w["id"] and p.frames[v] == w["end"] == r["end"] and
                    digest(read(p.text, v, w["bytes"])) == r["target_body_sha256"], "original FDE")
            if r["source"]["body_sha256"] == r["target_body_sha256"]:
                evidence["excluded"].append(v)
                continue
            start = w.get("source_offset", w.get("source_body_offset"))
            code = raw[start:start+w["bytes"]]
            require(key == r["source"]["body_sha256"] == digest(code), "unmodified compiler baseline")
            program = w.get("harness_program", "hl_w13_mono_bin")
            h = "w13" if folder == W13 else program.removeprefix("hl_w21_ihb_bin_").removesuffix("_w")
            lanes.setdefault(h, {})[v] = (w, code, program)
            p.rows[v] = dict(r, alternate_id=r["id"], original_equal=w["raw_equal_bytes"])
            evidence["originals"][v] = dict(version=w["crate_version"], symbol=w["source_symbol"], lane=h)
    require(len(p.rows) == 13 and len(evidence["excluded"]) == 1, "disjoint waves")
    for h, rows in lanes.items():
        lock = W13 / "harness/Cargo.lock" if h == "w13" else args.wave / "harness" / h / "Cargo.lock"
        require(digest(lock.read_bytes()) == LOCKS[h], "harness lock")
        program, = {name for _, _, name in rows.values()}
        paths = [f for f in sorted((args.build / h / DEPS).glob(program+"-*.rcgu.o"))
                 if f.read_bytes()[:4] == b"\x7fELF"]
        if h == "w13":
            paths = [f for f in paths if ".core-" in f.name or ".hl_w13_mono_lib-" in f.name
                     and "cgu.12." in f.name]
        symbols, _ = T["objects"](paths)
        for v, (w, code, _) in rows.items():
            hits = [(o, t) for name, (o, t) in symbols.items() if T["report_name"](name) == w["source_symbol"]
                    and t["st_info"]["type"] == "STT_FUNC" and o.get_section(t["st_shndx"]).data() == code]
            require(hits, "matching compiler "+h+" "+hex(v))
            obj, t = hits[0]
            refs = fields(obj, t)
            expected = [(f["offset"], f.get("kind", f.get("type")), f["addend"], f["width"]) for f in w["relocations"]]
            require(t["st_size"] == len(code) and not t["st_value"] and
                    [(j, k, a, 4) for j, k, a, s in refs] == expected and
                    all(a == -4 and code[j:j+4] == bytes(4) for j, k, a, s in refs) and
                    v in J["compatible"](p, code, expected), "complete compatible compiler section")
            by_va[v] = obj, t, code, refs, symbols
    p.earlier_guards = {}
    for v, r in registry.items():
        if r["label"].startswith("hashbrown (0.15.2)") and "scopeguard" in r["label"] and r["end"]-v in (162, 286):
            require(r["source"]["body_sha256"] == r["target_body_sha256"] ==
                    digest(read(p.text, v, p.frames[v]-v)), "independent guard")
            p.earlier_guards[v] = r["id"]
    return by_va, evidence


def locations(p):
    result = {}
    for q, dst in p.slots.items():
        if not p.relro["sh_addr"] <= q <= p.relro["sh_addr"]+p.relro["sh_size"]-24:
            continue
        offset = dst-p.base
        if 0 <= offset < len(p.ro):
            a, n, line, col = struct.unpack("<QQII", read(p.relro, q, 24))
            if a == 0 and 0 < n < 256:
                for name, suffix in PATHS.items():
                    if p.ro[offset:offset+n].endswith(suffix):
                        result[q] = name, line, col
    return result


def seed(p):
    report = (B["PACKET"] / "linked-comparison.json").read_bytes()
    require(digest(report) == SEED, "prior seed placement")
    evidence = json.loads(report)["storage"]
    slot = evidence["slot"]
    for w in evidence["witnesses"]:
        v = w["va"]
        j = v+w["offset"]
        require(v not in p.rows and p.frames[v] == v+w["length"] and
                j+4+struct.unpack("<i", read(p.text, j, 4))[0] == slot, "disjoint seed references")
    x, y = evidence["witnesses"]
    q, = map(int, evidence["edge"])
    require(x["va"] < q < p.frames[x["va"]] and read(p.text, q-1, 1) == b"\xe8" and
            q+4+struct.unpack("<i", read(p.text, q, 4))[0] == y["va"] and
            p.slot_for(evidence["storage"]) == slot, "prior seed edge")
    return evidence

def message(p, desc, labels, opts, v, got):
    prior, site = S["closest_reference"](labels, opts, v)
    starts = sorted(p.frames)
    sites = []
    for literal in opts:
        for q in labels[literal]:
            fn = starts[bisect_right(starts, q)-1]
            if fn in p.rows or q+25 > p.frames[fn]:
                continue
            data = read(p.text, q, 25)
            if data[:3] != b"\x48\x8d\x3d" or data[7:10] != b"\x48\x8d\x15" or data[14:21] != b"\xbe\x39\0\0\0\xff\x15":
                continue
            loc, slot = [q+j+4+struct.unpack_from("<i", data, j)[0] for j in (10, 21)]
            if desc.get(loc) == (R["RAW"], 35, 40) and slot == got:
                sites.append((q, fn, literal, loc))
    left, right = max(s for s in sites if s[0] < v), min(s for s in sites if v < s[0])
    require(left[2:] == right[2:] and left[1] != right[1] and prior != left[2], "bracketing vendor references")
    return left[2], dict(left=left, right=right, rejected_nearest=prior, site=site)

def compare(args):
    p = S["Placement"](args.build)
    by_va, facts = hashbrown_source(p, args)
    labels, _, _ = S["external_refs"](p.text, p.rows, set())
    desc = locations(p)
    starts = sorted(p.frames)
    facts["seed"] = seed(p)
    facts["witnesses"] = {}
    facts["guards"] = {}
    predicted, compiled, alternatives = {}, {}, set()
    for v, row in sorted(p.rows.items()):
        obj, t, code, refs, p.symbols = by_va[v]
        key = row["source"]["body_sha256"]
        compiled.setdefault(key, (obj, t, code, refs))
        version = facts["originals"][v]["version"]
        path = f"/hashbrown-{version}/src/raw/mod.rs".encode()
        anchors = [(site, q) for q, (name, l, col) in desc.items() if name == path for site in labels[q]]
        site, anchor = min(anchors, key=lambda pair: abs(pair[0]-v))
        owner = starts[bisect_right(starts, site)-1]
        require(owner not in p.rows and site+7 <= p.frames[owner] and
                site+7+struct.unpack("<i", read(p.text, site+3, 4))[0] == anchor, "disjoint descriptor")
        facts["witnesses"][v] = dict(site=site, parent=owner, descriptor=anchor)
        links = []
        if version == "0.16.1" and "unmatched_init" not in facts:
            x, y = next(val for name, val in p.symbols.items() if name.startswith(B["SEED"]+"10GlobalSeed9init_slow"))
            raw = x.get_section(y["st_shndx"]).data()
            require(not J["compatible"](p, raw, [(j, k, a, 4) for j, k, a, s in fields(x, y)]),
                    "different init variant")
            facts["unmatched_init"] = dict(length=len(raw), sha256=digest(raw))
        for ref in refs:
            j, k, a, s = ref
            opts = []
            if s.name in p.imports or "panicking" in s.name or "handle_alloc_error" in s.name:
                f = R["static_link"](p, obj, ref, {})
            elif "GLOBAL_SEED_STORAGE" in s.name:
                x, y = p.resolve(obj, s)
                sec = x.get_section(y["st_shndx"])
                require(sec["sh_type"] == "SHT_NOBITS" and y["st_size"] == 56 and sec["sh_addralign"] == 8 and
                        s.name.split("17h")[0] == facts["seed"]["static"].split("17h")[0], "seed symbol")
                f = F["field"](ref, "seed", facts["seed"]["slot"], facts["seed"]["storage"])
            elif k == 9:
                _, _, hits = p.function(obj, s)
                fn, = hits
                require("hash_bytes_long" in s.name or "reserve_rehash" in s.name, "single GOT helper")
                f = F["field"](ref, "GOT", p.slot_for(fn), fn)
            elif k == 4:
                x, y, opts = p.function(obj, s)
                size = y["st_size"]
                require("scopeguard" in y.name and size in (162, 286), "guard roles")
                if version == "0.16.1":
                    dst, = [q for q in opts if q in p.rows]
                    require(by_va[dst][1].name == y.name, "same compiler guard")
                else:
                    dst = min((q for q in opts if q not in p.rows), key=lambda q: abs(q-v))
                    require(dst in p.earlier_guards, "earlier version-specific guard")
                f = F["field"](ref, "guard", dst, sorted(opts))
                if version == "0.15.2":
                    f["basis"] = "nearest"
                facts["guards"].setdefault(v, {})[size] = dst
            else:
                x, y = p.resolve(obj, s)
                sec = x.get_section(y["st_shndx"])
                require(k == 2, "PC32 operand")
                if sec.name.startswith(".data.rel.ro"):
                    file, line, col = S["R"]["source_location"](x, y)
                    name, = [suffix for suffix in PATHS if file.endswith(suffix)]
                    require(name in (path, IDX), "correct compiler crate version")
                    options = [q for q, key in desc.items() if key == (name, line, col)]
                    destination = min(options, key=lambda q: abs(q-anchor))
                    f = F["field"](ref, "location", destination, R["display"]((name, line, col)))
                    opts = options
                    if len(opts) > 1:
                        f["basis"] = "nearest"
                else:
                    value, opts = p.literal(x, y)
                    if value == R["OVERFLOW"]:
                        panic, = [R["static_link"](p, obj, x, {})["destination"] for x in refs
                                  if x[3].name.endswith("9panic_fmt")]
                        addr, used = message(p, desc, labels, opts, v, panic)
                        f = F["field"](ref, "message", addr, used)
                        f["basis"] = "bracketing"
                    else:
                        require(value == bytes([128])*16, "control group")
                        addr, = opts
                        f = F["field"](ref, "literal", addr, value.hex())
            alternatives.update((v, j, q) for q in opts if q != f["destination"])
            links.append(f)
        predicted[v] = links, []
    result = Q["finish"](p, compiled, predicted, facts, alternatives)
    doc = json.loads(result["linked-comparison.json"])
    for r in doc["records"]:
        v = int(r["id"].rsplit("-", 1)[1], 16)
        obj, t, code, _, _ = by_va[v]
        require(digest(code) == r["unlinked_sha256"], "version-specific compiler source")
        r.update(symbol=T["report_name"](t.name), member=obj.filename)
    result["linked-comparison.json"] = (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()
    return result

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
