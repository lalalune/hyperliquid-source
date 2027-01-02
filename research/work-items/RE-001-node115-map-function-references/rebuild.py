"""Predict node #115 L1Map fields from other functions and independent ELF bindings."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image
from byte_progress import compare

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "28ff468840fd63e7676a52c7ddf06558bda382e928eee09220c11b2cb5d0b0e9"
SLOTS = "a06bacc4b8558da113cd5064008d689a829fc734f54fb8b80cf37119d49ebb2c"


def digest(data):
    return sha256(data).hexdigest()


def packet(name):
    return HERE.parent / ("RE-001-node115-foundation-map-" + name)


def signed(code, pos):
    return struct.unpack_from("<i", code, pos)[0]


def category(s):
    if "binary_search_by" in s:
        return "search"
    if "alloc..vec..spec_from_iter" in s:
        return "vector"
    if "insertion_sort_shift_left" in s:
        return "sort"
    if "BTreeMap" in s and "9from_iter" in s:
        return "tree"
    return None


def fixed(image):
    path = HERE.parent / "RE-002-node115-thinlto-external-slots-link/bindings.json"
    if not (digest(path.read_bytes()) == SLOTS):
        raise AssertionError()
    bindings = {(k, s): d for k, s, d in json.loads(path.read_bytes())["bindings"]}
    lookup = runpy.run_path(str(packet("lookup") / "verify.py"))
    if not (lookup["bucket"]["plt_import"](image, bindings[4, "_Unwind_Resume"]) == "_Unwind_Resume"):
        raise AssertionError()
    if not (lookup["search"]["memcmp_slot"](image) == bindings[9, "memcmp"]):
        raise AssertionError()
    for suffix, addr in [("_rjem_sdallocx", 0x635de30), ("16panic_in_cleanup", 0x1680cab),
                         ("13expect_failed", 0x1680bd0)]:
        slot, = [va for (k, s), va in bindings.items() if k == 9 and s.endswith(suffix)]
        if not (image.relative()[slot] == addr):
            raise AssertionError()
    return bindings


def calibrate(image, measured):
    """Two separate families share the Vec builder region. Join them through that region."""
    base, text = image.text_bytes()
    sources, links = [], {}
    for family, method, tags in [("demotion", "remove", {"vector", "search"}),
                                 ("promotion", "BTreeMap::from_iter", {"vector", "sort"})]:
        data = json.loads((packet(family) / "records.json").read_bytes())
        if not (data["target_sha256"] == TARGET):
            raise AssertionError()
        for r in data["records"] + data["rechecked"]:
            if r["method"] != method or not r.get("bindings"):
                continue
            a = r["start"]
            if not (a not in measured and image.exact_fde(a)[1] == r["end"]):
                raise AssertionError()
            raw = text[a-base:r["end"]-base]
            if not (digest(raw) == r["target_body_sha256"]):
                raise AssertionError()
            fields = {}
            for e in r["bindings"]:
                tag, pos = category(e.get("symbol", "")), e["offset"]
                if tag not in tags:
                    continue
                if not (tag not in fields and e["kind"] == 4 and raw[pos-1] == 0xe8):
                    raise AssertionError()
                d = a + pos + 4 + signed(raw, pos)
                if not (d == e["destination"] and d not in measured):
                    raise AssertionError()
                if not (image.exact_fde(d)[1] == d + e["target_size"]):
                    raise AssertionError()
                if not (digest(text[d-base:d-base+e["target_size"]]) == e["target_hash"]):
                    raise AssertionError()
                fields[tag] = [pos, d]
                if not (links.setdefault((a >> 20, tag), d >> 20) == d >> 20):
                    raise AssertionError()
            if not (fields.keys() == tags):
                raise AssertionError()
            sources.append([family, a, fields])
    if not (Counter(s[0] for s in sources) == {"demotion": 22, "promotion": 82}):
        raise AssertionError()
    regions = {}
    for owner, tag in links:
        if tag == "search":
            vector = links[owner, "vector"]
            tree, = [x for x, t in links if t == "sort" and links[x, "vector"] == vector]
            regions[owner] = dict(vector=vector, search=links[owner, tag], tree=tree, sort=links[tree, "sort"])
    if not (len(regions) == 3):
        raise AssertionError()
    return regions, sources


def index_helpers(image, measured):
    base, text = image.text_bytes()
    idx = defaultdict(list)
    for a, end in image.fde_ends.items():
        if base <= a < end <= base + len(text) and a not in measured:
            idx[a >> 20, end - a, text[a-base:a-base+4]].append(a)
    return text, base, idx


def helper_sites(index, region, body, offsets):
    """Scan all other FDEs of this size and prefix in the independently selected region."""
    text, base, idx = index
    if not (all(p >= 4 and body[p:p+4] == bytes(4) for p in offsets)):
        raise AssertionError()
    sites = []
    for a in idx.get((region, len(body), body[:4]), []):
        trial = bytearray(text[a-base:a-base+len(body)])
        for p in offsets:
            trial[p:p+4] = bytes(4)
        if trial == body:
            sites.append(a)
    return sorted(sites)


def shape(code, fields):
    return digest(code), tuple((f["offset"], f["kind"], f["addend"]) for f in fields)


def options(module, objects, names):
    """Compare the requested fields of every layout with this exact unlinked parent."""
    rows = defaultdict(set)
    for name in names:
        build, section, _ = objects[name]
        for off, kind, addend, (label, sec, _) in build.operands(section):
            if not (addend == -4):
                raise AssertionError()
            sym = module["bucket"]["code_symbol"](build, label, sec)
            if kind == 2:
                value = ("data",)
            elif sym not in objects:
                value = ("external", sym)
            elif kind == 4 and category(sym):
                body, fields = module["source"](objects, sym)
                value = (category(sym), body, shape(body, fields)[1])
            else:
                value = ("other",)
            rows[off, kind, addend].add(value)
    return rows


def prepare(folder, kind, data, index, regions, bindings):
    module = runpy.run_path(str(packet(kind) / "verify.py"))
    objects, roots = module["inputs"](folder / kind)
    archive = bytes.fromhex((packet(kind) / "rebuilt.hex").read_text())
    by_shape = defaultdict(list)
    for case, sym in roots.items():
        by_shape[shape(*module["source"](objects, sym))].append(case)
    for i, r in enumerate(data["records"]):
        if r["dependency"]:
            continue
        a, n, p = r["start"], r["end"] - r["start"], r["source_offset"]
        raw = archive[p:p+n]
        if not (digest(raw) == r["source_body_sha256"]):
            raise AssertionError()
        signature = shape(raw, r["relocations"])
        cases = sorted(by_shape[signature])
        if not (r["layout"] in cases):
            raise AssertionError()
        rows = options(module, objects, {roots[c] for c in cases})
        if not (set(signature[1]) == set(rows)):
            raise AssertionError()
        plan = []
        for off, k, add in signature[1]:
            if not (raw[off:off+4] == bytes(4)):
                raise AssertionError()
            variants = rows[off, k, add]
            field = dict(offset=off, kind=k, addend=add)
            plan.append(field)
            if len(variants) != 1:
                field.update(role="ambiguous", variants=len(variants))
                continue
            tag, *args = next(iter(variants))
            field["role"] = tag
            if tag == "external":
                sym, = args
                field.update(symbol=sym, predicted=bindings[k, sym])
            elif tag not in ("data", "other") and (a >> 20) in regions:
                body, relocs = args
                region = regions[a >> 20][tag]
                sites = helper_sites(index, region, body, [v[0] for v in relocs])
                field.update(helper_sha256=digest(body), helper_size=len(body), fields=relocs,
                             region=region, candidates=sites)
                if len(sites) == 1:
                    field["predicted"] = sites[0]
        yield kind, i, cases, raw, plan


def check_archives(folder, image, docs):
    """After prediction, rerun both full original experiments, including all their controls."""
    changes = {}
    for name, original in docs.items():
        harness = runpy.run_path(str(packet(name) / "verify.py"))
        fresh, code = harness["verify"](image, *harness["inputs"](folder / name))
        if not (code == bytes.fromhex((packet(name) / "rebuilt.hex").read_text())):
            raise AssertionError()
        changed_ids, aliases = [], {}
        for old, new in zip(original["rechecked"], fresh["rechecked"], strict=True):
            if old["prior_id"] != new["prior_id"]:
                if not (old["start"] == new["start"]):
                    raise AssertionError()
                changed_ids.append([old["start"], old["prior_id"], new["prior_id"]])
                new["prior_id"] = old["prior_id"]

        def names(doc):
            return re.findall(r'17h[0-9a-f]{16}E(?:\.llvm\.\d+)?', json.dumps(doc))

        for old, new in zip(names(original), names(fresh), strict=True):
            if old != new:
                aliases.setdefault(old, set()).add(new)
        # Compare decoded JSON, retaining every field except these token changes.
        def stable(doc):
            return re.sub(r'17h[0-9a-f]{16}E(?:\.llvm\.\d+)?', '@', json.dumps(doc, sort_keys=True))

        if not (stable(original) == stable(fresh)):
            raise AssertionError()
        changes[name] = dict(compiler_sha256=digest(code), renamed=changed_ids,
                             suffixes={k: sorted(v) for k, v in aliases.items()})
        print(name, len(code), digest(code), "changed suffixes", len(aliases), "earlier ids", len(changed_ids))
    return changes


def evaluate(image, docs, old, plans):
    text_va, text = image.text_bytes()
    records, previous, blob = [], [], bytearray()
    totals, roles = Counter(), Counter()
    for name, i, cases, raw, plan in plans:
        r = docs[name]["records"][i]
        a, end = r["start"], r["end"]
        w = old[a]
        if not (image.exact_fde(a)[1] == end == w["end"]):
            raise AssertionError()
        target = text[a-text_va:end-text_va]
        if not (digest(target) == w["target_body_sha256"] == r["target_body_sha256"]):
            raise AssertionError()
        if not (digest(raw) == w["source"]["body_sha256"]):
            raise AssertionError()
        if not (w["component"] == "foundation" and "dependency" not in w):
            raise AssertionError()
        if not (w["evidence"] == str((packet(name) / "records.json").relative_to(ROOT))):
            raise AssertionError()
        if not (compare(raw, target, r["relocations"]) == r["comparison"]):
            raise AssertionError()
        linked, shifted, trial = bytearray(raw), bytearray(raw), bytearray(raw)
        pending, unpredicted = [], []
        for f, spec in zip(plan, r["relocations"], strict=True):
            pos = f["offset"]
            seen = a + pos + 4 + signed(target, pos)
            f["observed"] = seen
            d = f.get("predicted")
            if d is not None:
                struct.pack_into("<i", trial, pos, d - a - pos - 4)
            else:
                unpredicted.append(spec)
            if d != seen:
                if not (f["role"] != "external"):
                    raise AssertionError()
                if d is not None:
                    totals["wrong"] += 1
                pending.append(spec)
                continue
            linked[pos:pos+4] = trial[pos:pos+4]
            struct.pack_into("<i", shifted, pos, d + 8 - a - pos - 4)
            if not (shifted[pos:pos+4] != target[pos:pos+4]):
                raise AssertionError()
            roles[f["role"]] += 1
        before = r["comparison"]["raw_equal_bytes"]
        after = compare(linked, target, pending)
        if not (after["relocation_qualified"] and (linked == target) == (not pending)):
            raise AssertionError()
        improved = after["raw_equal_bytes"] > before
        rec = dict(id=w["id"], packet=name, index=i, start=a, end=end, cases=cases, plan=plan,
                   trial_sha256=digest(trial), trial=compare(trial, target, unpredicted),
                   shifted_sha256=digest(shifted), source_offset=len(blob), source_body_sha256=digest(linked),
                   target_body_sha256=digest(target), raw_before=before, comparison=after,
                   relocations=pending, registered=improved)
        if trial != linked:
            if not (not rec["trial"]["relocation_qualified"]):
                raise AssertionError()
            rec["rejected_hex"] = trial.hex()
        if improved:
            rec["previous"] = len(previous)
            previous.append(w)
        else:
            if not (linked == raw):
                raise AssertionError()
        records.append(rec)
        blob.extend(linked)
        totals.update(bytes=len(raw), before=before, after=after["raw_equal_bytes"],
                      placed=len(plan)-len(pending), remaining=len(pending),
                      exact=int(not pending), improved=int(improved))
    print(dict(totals), dict(roles))
    print("exact", [hex(r["start"]) for r in records if not r["relocations"]])
    return records, previous, blob, totals, roles


def encode(obj):
    return (json.dumps(obj, separators=(",", ":"), sort_keys=True) + "\n").encode()


def main():
    if not __debug__:
        raise RuntimeError("assertions required")
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("build", type=Path)
    args.add_argument("registry", type=Path)
    args.add_argument("--output", type=Path)
    request = args.parse_args()
    image = load_image()
    if not (digest(image.blob) == TARGET and digest(request.registry.read_bytes()) == BASE):
        raise AssertionError()
    old = {w["start"]: w for w in json.loads(request.registry.read_bytes())["windows"] if w["target"] == "node115"}
    docs = {tag: json.loads((packet(tag) / "records.json").read_bytes()) for tag in ("lookup", "bulk")}
    measured = {r["start"] for d in docs.values() for r in d["records"] if not r["dependency"]}
    if not (len(measured) == 205 and all(d["target_sha256"] == TARGET for d in docs.values())):
        raise AssertionError()
    bindings = fixed(image)
    regions, anchors = calibrate(image, measured)
    index = index_helpers(image, measured)
    plans = [row for tag, doc in docs.items() for row in
             prepare(request.build, tag, doc, index, regions, bindings)]
    print("frozen", len(plans), "regions", regions)
    if not (len(plans) == len(measured)):
        raise AssertionError()
    rows, previous, code, totals, roles = evaluate(image, docs, old, plans)
    if not ((totals["placed"], totals["wrong"], totals["improved"], totals["exact"]) == (769, 3, 201, 2)):
        raise AssertionError()
    changes = check_archives(request.build, image, docs)
    report = dict(target_sha256=TARGET, base_sha256=BASE, anchors=anchors, regions=regions,
                  totals=totals, roles=roles, records=rows)
    for name, data in [("comparison.json", encode(report)), ("previous.json", encode(previous)),
                       ("metadata.json", encode(changes)),
                       ("placed.bin", bytes(code))]:
        print(digest(data), name)
        if request.output:
            request.output.mkdir(exist_ok=True, parents=True)
            (request.output / name).write_bytes(data)
        else:
            if not ((HERE / name).read_bytes() == data):
                raise AssertionError()


if __name__ == "__main__":
    main()
