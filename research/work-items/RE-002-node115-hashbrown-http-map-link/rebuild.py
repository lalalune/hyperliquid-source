"""Rebuild Wave 3 HTTP map access, raw clear and Arc holder drop bodies."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
H = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-hash-calls-link/rebuild.py"))
P, Z, S, T, F, digest, fields, read, require = (
    H[k] for k in ("P", "Z", "S", "T", "F", "digest", "fields", "read", "require")
)
W3 = PACKET.parent / "RE-002-node115-zforks-wave3-byte-matches"
ARCHIVE = "3ebd0d9095d56529d7eddadf38029a54098c26e16466f09032d1a17c5594dc88"
CENSUS = "1636da857dcf05ff78f791a97e363b3c663f939d91310440d70b77a3a9efaea6"
LOCK = "0bf4e3419521feb0cb2399c7a93e363e398b1032b3069f8e08b9559e79d9a96a"
MANIFEST = "71e6c1e2eec20207a0617de674ca30bbab7ab1ea0091e8b2aa26f700cf9edf8b"
MAIN = "c539ff6cb5a1a14c0a97f52dcf5ac253d8d0df1d5fcec0ca7e5f5d176843d0dc"
BIN = "zforks_w3_net_async"


def templates(p, args):
    src, records, prior = (W3 / "bodies.bin").read_bytes(), (W3 / "records.json").read_bytes(), args.registry.read_bytes()
    require(digest(src) == ARCHIVE and digest(records) == CENSUS and digest(prior) == P["REGISTRY"],
            "pinned census")
    require([digest((W3 / "w3_net_async" / f).read_bytes()) for f in ("Cargo.lock", "Cargo.toml", "src/main.rs")]
            == [LOCK, MANIFEST, MAIN], "Wave 3 harness")
    registry = {r["start"]: r for r in json.loads(prior)["windows"] if r["target"] == "node115"}
    wanted, p.rows = {}, {}
    for w in json.loads(records)["records"]:
        if w["crate"] != "hashbrown" or w["bin_name"] != BIN or w["size"] not in (263, 388, 397, 436, 730, 830, 855):
            continue
        v = w["start"]
        row = registry[v]
        code = src[w["source_offset"]:w["source_offset"]+w["size"]]
        key = digest(code)
        require(key == w["source_body_sha256"] == row["source"]["body_sha256"] and
                w["target_body_sha256"] == row["target_body_sha256"] != key and
                v+len(code) == w["end"] == row["end"] == p.frames[v] and
                row["id"] == f"node115-zforks-w3-vendored-crates-{v:x}", "registered complete FDE")
        require(wanted.setdefault(key, w)["relocations"] == w["relocations"], "duplicate field layout")
        p.rows[v] = dict(row, alternate_id=row["id"])
    require(len(wanted) == 9 and len(p.rows) == 22, "Wave 3 group")
    paths = sorted(f for f in sorted(args.deps.glob(BIN+"-*.*.rcgu.o"))
                   if f.name.split(".")[1].startswith((BIN, "axum-", "http-", "alloc-", "core-")))
    p.symbols, _ = T["objects"](paths)
    candidates = defaultdict(list)
    for name, (obj, t) in sorted(p.symbols.items()):
        if "hashbrown" not in name or t["st_info"]["type"] != "STT_FUNC":
            continue
        code = obj.get_section(t["st_shndx"]).data()
        key = digest(code)
        if key not in wanted:
            continue
        w = wanted[key]
        if obj.filename.split(".")[1].split("-")[0] != w["cgu"].split(".")[1].split("-")[0]:
            continue
        refs = fields(obj, t)
        layout = [(x["offset"], x["kind"], x["addend"], x["width"]) for x in w["relocations"]]
        require(not t["st_value"] and len(code) == t["st_size"] == w["size"] and
                [(j, k, a, 4) for j, k, a, s in refs] == layout and
                all(code[j:j+4] == bytes(4) and k in (4, 9) and a == -4 for j, k, a, s in refs),
                "complete compiler layout")
        candidates[key].append((obj, t, code, refs))
    compiled, info = {}, {}
    for key, w in sorted(wanted.items()):
        choices = sorted(candidates[key], key=lambda c: (c[1].name != w["symbol"], c[0].filename, c[1].name))
        require(choices, "missing compiler template " + key)
        obj, t, code, refs = choices[0]
        _, _, hits = p.function(obj, t)
        cohort = sorted(v for v, r in p.rows.items() if r["source"]["body_sha256"] == key)
        require(cohort == sorted(hits), "whole-ELF discovery")
        compiled[key] = (obj, t, code, refs)
        info[key] = dict(historical=w["symbol"], matches=cohort,
                         symbols=[T["report_name"](y.name) for x, y, _, _ in choices])
    p.registered_hashes = {v: r for v, r in registry.items()
                           if r["end"]-v == 604 and "8hash_one17h" in r["label"]}
    return compiled, info


def archived_hash(p):
    # The Wave 3 allocator/profile reproduces the map callers, but its
    # nested hash_one has a different layout. Test the archived Wave 4
    # family independently, retaining the Wave 3 negative.
    raw, layout = H["archived"](next(iter(p.registered_hashes.values())), None)
    require(len(raw) == 604 and [k for j, k, a, w in layout] == [2, 2, 4, 4, 4, 4, 4],
            "two constants and five nested writes")
    excluded = {j+i for j, k, a, width in layout for i in range(width)}
    hits = []
    for v in p.by_length[len(raw)]:
        native = read(p.text, v, len(raw))
        if all(i in excluded or x == y for i, (x, y) in enumerate(zip(native, raw, strict=True))):
            hits.append(v)
    require(set(hits) == set(p.registered_hashes) and len(hits) == 3, "all compatible hash helpers")
    for v in hits:
        row = p.registered_hashes[v]
        require(H["archived"](row, None) == (raw, layout) and p.frames[v] == row["end"] and
                row["target_body_sha256"] == digest(read(p.text, v, len(raw))), "outside hash body")
    return dict(source=digest(raw), length=len(raw), options=sorted(hits))


def routes(p, compiled):
    helpers, roles = {}, {}
    archived = archived_hash(p)
    for key, (obj, t, code, refs) in compiled.items():
        kinds = []
        for j, k, a, s in refs:
            if s.name in p.imports:
                require(k == (4 if s.name == "_Unwind_Resume" else 9), "import transfer")
                kinds.append(s.name)
                continue
            if "8hash_one17h" in s.name:
                owner, fn = p.resolve(obj, s)
                raw = owner.get_section(fn["st_shndx"]).data()
                excluded = {off+i for off, kind, addend, sym in fields(owner, fn) for i in range(4)}
                require(len(raw) == 459 and k == 4 and j in (28, 39, 44), "different Wave 3 hash")
                for v in p.by_length[len(raw)]:
                    native = read(p.text, v, len(raw))
                    require(any(i not in excluded and x != y for i, (x, y) in enumerate(zip(native, raw, strict=True))),
                            "no Wave 3 hash candidates")
                proof = dict(archived, rejected=digest(raw), rejected_length=len(raw))
                require(helpers.setdefault("hash_one", proof) == proof, "shared hash variant")
                kinds.append("hash_one")
                continue
            owner, fn, hits = p.function(obj, s)
            names = {"ascii": "27eq_ignore_ascii_case", "scheme": "uri..scheme..Scheme",
                     "drop": "9drop_slow17h", "panic": "panic_in_cleanup"}
            role, = [r for r, part in names.items() if part in fn.name]
            require(k == (4 if role in ("hash_one", "ascii") else 9) and
                    len(hits) == (3 if k == 4 else 1) and p.rows.keys().isdisjoint(hits), "helper extent")
            blob = owner.get_section(fn["st_shndx"]).data()
            require(not fn["st_value"] and len(blob) == fn["st_size"] and
                    all(p.frames[v] == v+len(blob) for v in hits), "complete helper")
            proof = dict(source=digest(blob), length=len(blob), options=sorted(hits))
            require(helpers.setdefault(role, proof) == proof, "identical helper classes")
            kinds.append(role)
        roles[key] = kinds
    require(set(helpers) == {"hash_one", "ascii", "scheme", "drop", "panic"}, "helper classes")
    hashes = set(helpers["hash_one"]["options"])
    ascii_eq = set(helpers["ascii"]["options"])
    events = defaultdict(list)
    for q, fn, dst in H["outside"](p, hashes | ascii_eq):
        events[fn].append((q, dst))
    pairs = []
    for fn, seq in sorted(events.items()):
        a = [(q, d) for q, d in seq if d in hashes]
        b = [(q, d) for q, d in seq if d in ascii_eq]
        if a and b:
            (q, h), = a
            (r, c), = b
            pairs.append((fn, q, h, r, c))
    require(len(pairs) == 9 and {r[2] for r in pairs} == hashes and len({r[4] for r in pairs}) == 1,
            "nine paired callers outside the measured functions")
    return helpers, roles, pairs


def compare(args):
    p = S["Placement"](args.deps)
    p.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    compiled, info = templates(p, args)
    helpers, roles, pairs = routes(p, compiled)
    predicted, supports, alternatives = {}, {}, set()
    for v, row in sorted(p.rows.items()):
        key = row["source"]["body_sha256"]
        obj, t, code, refs = compiled[key]
        plan = {}
        if len(code) not in (263, 436):
            near = sorted(pairs, key=lambda z: abs(z[0]-v))[:3]
            (h, c), = {(r[2], r[4]) for r in near}
            require(h == min(helpers["hash_one"]["options"], key=lambda x: abs(x-v)), "outside pair agreement")
            plan = {"hash_one": h, "ascii": c}
            supports[v] = near
        links = []
        for ref, role in zip(refs, roles[key], strict=True):
            j, k, a, s = ref
            if role in plan:
                dest, options = plan[role], helpers[role]["options"]
                links.append(F["field"](ref, "callee", dest, role))
            else:
                if role in helpers:
                    target, = helpers[role]["options"]
                    dest = p.slot_for(target)
                    require(p.got[dest] == target, "GOT target")
                else:
                    dest = p.imports[role]
                options = [p.imports["_rjem_malloc" if k == 9 else "_rjem_sdallocx"]]
                links.append(F["field"](ref, "GOT" if k == 9 else "unwind", dest, role))
            alternatives.update((v, j, x) for x in options if x != dest)
        predicted[v] = links, []
    controls = []
    for v, j, dst in sorted(alternatives):
        trial = struct.pack("<i", dst-v-j-4)
        require(trial != read(p.text, v+j, 4), "incorrect destination")
        controls.append(dict(va=v, offset=j, destination=dst, encoded=trial.hex()))
    for v, row in p.rows.items():
        code = compiled[row["source"]["body_sha256"]][2]
        row["original_equal"] = sum(a == b for a, b in zip(code, read(p.text, v, len(code)), strict=True))
    inputs = dict(lock=LOCK, manifest=MANIFEST, main=MAIN, archive=ARCHIVE, census=CENSUS,
                  baseline_sha256=P["REGISTRY"], templates=info, helpers=helpers, roles=roles,
                  outside=pairs, witnesses=supports, controls=controls)
    result = Z["X"]["score"](p, compiled, predicted, [], inputs)
    linked = result["linked-code.bin"]
    summary = json.loads(result["partial-comparison.json"])
    require(len(linked) == 10736 and len(controls) == 137 and
            summary["all_fields"] == {"placed": 107, "relocations": 107, "unresolved": 0}, "complete placement")
    for row in json.loads(result["linked-comparison.json"])["records"]:
        v = int(row["id"].rsplit("-", 1)[1], 16)
        code = bytearray(linked[row["offset"]:row["offset"]+row["length"]])
        native = read(p.text, v, p.frames[v]-v)
        require(code == native, "unmasked FDE")
        for j in range(len(code)):
            code[j] ^= 1
            require(code != native, "bit mutation")
            code[j] ^= 1
    print(S["TARGET"], "22 FDEs, 107 transfers, 137 wrong destinations and 10736 bit flips rejected")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("deps", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
