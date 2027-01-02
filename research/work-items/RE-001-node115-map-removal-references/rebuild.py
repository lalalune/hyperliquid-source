"""Hold out node #115 L1Map operands and test predictions from other code."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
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

common = runpy.run_path(str(HERE.parent / "RE-001-node115-map-function-references/rebuild.py"))
TARGET = common["TARGET"]
BASE = "fe91e146472209b3f77b7450a8550b56d1b33a076c0619408bc0cfee181eb020"
packet, digest, encode = common["packet"], common["digest"], common["encode"]
shape, signed = common["shape"], common["signed"]
direct = runpy.run_path(str(packet("demotion") / "verify.py"))
occupied = direct["removal"]
KINDS = ("demotion", "wide", "removal")


def role(name):
    tag = common["category"](name)
    if tag:
        return tag
    if "drop_in_place" in name:
        return "drop_in_place"
    if "4drop17h" in name:
        return next(t for t in ("IntoIter", "VecDeque", "BTreeMap") if t in name) + "_drop"
    method = direct["method"](name)
    if not (method in ("dying_next", "remove", "remove_kv", "remove_kv_tracking", "wrap_copy")):
        raise AssertionError(name)
    return method


def data_key(objects, owner, label, section, value):
    if not section:
        owner, section, value = objects[label]
    data = owner.data[section][value:]
    if section.startswith(".rodata"):
        return data.decode()
    if not (section.startswith(".data.rel.ro") and len(data) == 24):
        raise AssertionError()
    (off, kind, add, (_, sec, begin)), = owner.operands(section)
    if not ((off, kind) == (value, 1)):
        raise AssertionError()
    size, line, col = struct.unpack_from("<QII", data, 8)
    path = owner.data[sec][begin+add:begin+add+size].decode()
    if path.endswith("src/l1_map.rs"):
        return "base/src/l1_map/entry.rs", 210, 39
    if not (path.startswith("/rustc/59807616e") and "/library/alloc/" in path):
        raise AssertionError()
    return path, line, col


def compiler_fields(objects, names, bindings):
    options = defaultdict(set)
    for name in sorted(names):
        build, sec, _ = objects[name]
        for p, k, add, (label, section, value) in build.operands(sec):
            if not (add == -4):
                raise AssertionError()
            if k == 2:
                entry = ("data", data_key(objects, build, label, section, value))
            else:
                sym = direct["bucket"]["code_symbol"](build, label, section)
                if (k, sym) in bindings:
                    entry = ("external", sym)
                else:
                    if not (k == 4):
                        raise AssertionError()
                    code, fields = direct["source"](objects, sym)
                    entry = (role(sym), code, shape(code, fields)[1])
            options[p, k, add].add(entry)
    return options


def parents(folder, docs, bindings):
    for tag in KINDS:
        harness = runpy.run_path(str(packet(tag) / "verify.py"))
        inputs = harness["inputs"](folder / tag)
        if tag == "removal":
            objects = inputs
            roots = {n: occupied["root_symbol"](objects, n) for n in objects
                     if re.fullmatch("K[A-Z0-9]+_V[A-Z0-9]+", n)}
        else:
            objects, roots = inputs
        if not (len(roots) == dict(demotion=51, removal=10, wide=8)[tag]):
            raise AssertionError()
        groups = defaultdict(list)
        for case, sym in roots.items():
            groups[shape(*direct["source"](objects, sym))].append(case)
        archive = bytes.fromhex((packet(tag) / "rebuilt.hex").read_text())
        for i, row in enumerate(docs[tag]["records"]):
            if row["dependency"]:
                continue
            a, off = row["start"], row["source_offset"]
            raw = archive[off:off+row["end"]-a]
            key = shape(raw, row["relocations"])
            cases = sorted(groups[key])
            if not (cases and digest(raw) == row["source_body_sha256"]):
                raise AssertionError()
            fields = compiler_fields(objects, {roots[c] for c in cases}, bindings)
            if not (fields.keys() == set(key[1])):
                raise AssertionError()
            plan = []
            for pos, k, add in key[1]:
                if not (raw[pos:pos+4] == bytes(4)):
                    raise AssertionError()
                variants = fields[pos, k, add]
                t, = {v[0] for v in variants}
                plan.append(dict(offset=pos, kind=k, addend=add, role=t, variants=sorted(variants)))
            yield a, (tag, i, cases, raw, plan)


def external(image):
    slots = common["fixed"](image)
    for name, dest in occupied["FIXED"].items():
        if name not in ("5panic", "13unwrap_failed", "expect_failed"):
            continue
        suffix = "6option13unwrap_failed" if name == "13unwrap_failed" else name
        addr, = [addr for (k, sym), addr in slots.items() if k == 9 and sym.endswith(suffix)]
        if not (image.relative()[addr] == dest):
            raise AssertionError()
    return slots


def data_anchors(image, measured, keys):
    """Find independent complete error tails, including their calls and string lengths."""
    base, text = image.text_bytes()
    result = defaultdict(list)
    for pattern, offsets, calls in [
        (rb'\x48\x8d\x3d....\xff\x15....\x48\x8d\x3d....\x48\x8d\x15....'
         rb'\xbe\x21\0\0\0\xff\x15....', (3, 16, 23), ((9, "13unwrap_failed"), (34, "5panic"))),
        (rb'\x48\x8d\x3d....\x48\x8d\x15....\xbe\x14\0\0\0\xff\x15....',
         (3, 10), ((21, "expect_failed"),))
    ]:
        for match in re.finditer(pattern, text, re.S):
            pc = base + match.start()
            a = image.starts[bisect_right(image.starts, pc)-1]
            if a in measured or pc + len(match[0]) > image.fde_ends[a]:
                continue

            def destination(i):
                return pc + i + 4 + signed(match[0], i)

            if any(image.relative().get(destination(p)) != occupied["FIXED"][sym] for p, sym in calls):
                continue
            triples = []
            for pos in offsets:
                dest = destination(pos)
                if dest in image.relative():
                    size, line, col = struct.unpack("<QII", direct["read_at"](image, dest+8, 16))
                    key = direct["read_at"](image, image.relative()[dest], size).decode(), line, col
                else:
                    size = 20 if len(offsets) == 2 else 33
                    key = direct["read_at"](image, dest, size).decode()
                if key in keys:
                    triples.append((key, pos, dest))
            if len(triples) == len(offsets):
                for key, pos, dest in triples:
                    result[key].append((a, pc+pos-a, dest))
    if not (result.keys() == keys):
        raise AssertionError((keys, list(result)))
    return result


def witnesses(image, measured, plans):
    """Store peer evidence separately. A parent cannot vote on its own prediction."""
    out = {}
    base, text = image.text_bytes()
    for a, (_, _, _, _, plan) in plans.items():
        out[a] = [(f["role"], f["offset"]) for f in plan if f["role"] not in ("external", "data")]
    for packet_name in ("lookup", "helpers"):
        doc = json.loads((packet(packet_name) / "records.json").read_bytes())
        if not (doc["target_sha256"] == TARGET):
            raise AssertionError()
        for r in doc["records"] + doc.get("rechecked", []):
            a = r["start"]
            if a in measured or not r.get("bindings"):
                continue
            fields = []
            for f in r["bindings"]:
                if f["kind"] != 4:
                    continue
                name = f.get("symbol", "")
                t = common["category"](name)
                if not t:
                    t = next((x for x in ("remove_kv_tracking", "dying_next", "wrap_copy") if x in name), None)
                if not t and "4drop17h" in name:
                    t = next((x + "_drop" for x in ("IntoIter", "VecDeque", "BTreeMap") if x in name), None)
                if t:
                    fields.append((t, f["offset"]))
            if fields:
                if not (image.exact_fde(a)[1] == r["end"]):
                    raise AssertionError()
                if not (digest(text[a-base:r["end"]-base]) == r["target_body_sha256"]):
                    raise AssertionError()
                if not (a not in out):
                    raise AssertionError()
                out[a] = fields
    links = {}
    for a, fields in out.items():
        edges = defaultdict(list)
        for tag, p in fields:
            dst = a+p+4+signed(text, a+p-base)
            if not (text[a+p-base-1] == 0xe8 and dst not in measured):
                raise AssertionError()
            image.exact_fde(dst)
            edges[tag].append([p, dst])
        links[a] = edges
    return links


def select_helper(field, a, links, index):
    """Unify all equivalent layouts. A hit must survive the union of their helper sites."""
    tag = field["role"]
    peers = {b: edges for b, edges in links.items() if b != a and b >> 20 == a >> 20}
    regions = sorted({d >> 20 for edges in peers.values() for _, d in edges.get(tag, [])})
    if not regions and tag == "VecDeque_drop":
        regions = sorted({d >> 20 for edges in peers.values() for _, d in edges.get("wrap_copy", [])})
        field["region_source"] = "wrap_copy"
    if not regions and tag == "remove_kv_tracking":
        near = sorted((b for b in links if b != a and tag in links[b]), key=lambda b: (abs(a-b), b))[:2]
        votes = {d >> 20 for b in near for _, d in links[b][tag]}
        if len(votes) == 1 and len(near) == 2:
            regions = sorted(votes)
            field["near"] = near
    field.update(regions=regions, helpers=[])
    candidates = set()
    for _, code, spec in field.pop("variants"):
        sites = []
        for region in regions or sorted(set(k[0] for k in index[2])):
            sites.extend(common["helper_sites"](index, region, code, [f[0] for f in spec]))
        field["helpers"].append(dict(sha256=digest(code), size=len(code), fields=spec, sites=sites))
        candidates.update(sites)
    field["candidates"] = sorted(candidates)
    if len(candidates) == 1:
        field.update(predicted=next(iter(candidates)), method="shape")


def join_peer(field, a, links, plans):
    if "predicted" in field:
        return
    tag = field["role"]
    peers = {b: edges for b, edges in links.items() if b != a and b >> 20 == a >> 20}
    candidates = field.get("candidates", [])
    # Conditional predictions only use a *different* field as a join key.
    # vector -> search / iterator cleanup, then search -> wrap_copy / cleanup.
    if tag not in ("vector", "search", "wrap_copy", "dying_next", "IntoIter_drop", "BTreeMap_drop"):
        return
    for key in ("vector", "search"):
        if key == tag or key not in links[a]:
            continue
        (pos, address), = links[a][key]
        if not (pos != field["offset"]):
            raise AssertionError()
        if tag == "vector":
            # Do not use a search that depends on this same vector.
            if not any(f["role"] == "search" and f.get("method") == "shape"
                       and f["predicted"] == address for f in plans[a][4]):
                continue
        group = []
        for b, edges in peers.items():
            if key == "search" and tag == "wrap_copy" and b not in plans:
                continue
            if any(v == address for _, v in edges.get(key, [])):
                group.extend([b, p, d] for p, d in edges.get(tag, []))
        choices = {v for _, _, v in group}
        if len(choices) != 1:
            continue
        pred, = choices
        if tag in ("search", "wrap_copy", "vector") and pred not in candidates:
            continue
        field.update(predicted=pred, method="peer", join=[key, pos, address], peers=sorted(group))
        return


def predict(image, plans, bindings):
    measured = set(plans)
    links = witnesses(image, measured, plans)
    index = common["index_helpers"](image, measured)
    keys = {v[1] for row in plans.values() for f in row[4] if f["role"] == "data" for v in f["variants"]}
    anchors = data_anchors(image, measured, keys)
    for a, (_, _, _, _, fields) in plans.items():
        for field in fields:
            tag = field["role"]
            if tag == "external":
                (_, symbol), = field.pop("variants")
                field.update(method="external", symbol=symbol, predicted=bindings[field["kind"], symbol])
            elif tag == "data":
                (_, key), = field.pop("variants")
                matches = sorted(anchors[key], key=lambda row: (abs(row[0]-a), row))
                if not (len(matches) >= 2):
                    raise AssertionError()
                field.update(value=key, witnesses=matches[:2])
                if matches[0][2] == matches[1][2] and matches[0][0] != matches[1][0]:
                    field.update(predicted=matches[0][2], method="data")
            else:
                select_helper(field, a, links, index)
    for a, (_, _, _, _, fields) in plans.items():
        for field in fields:
            join_peer(field, a, links, plans)
    return links, [dict(value=k, refs=anchors[k]) for k in sorted(keys, key=str)]


def replay(folder, image, docs, registry):
    """Compare by FDE across registry moves, retaining every compiler hash-token change."""
    metadata = {}
    for tag, doc in docs.items():
        mod = runpy.run_path(str(packet(tag) / "verify.py"))
        args = mod["inputs"](folder / tag)
        fresh, code = mod["verify"](image, *((args,) if tag == "removal" else args))
        if not (code == bytes.fromhex((packet(tag) / "rebuilt.hex").read_text())):
            raise AssertionError()
        if not (fresh.keys() == doc.keys()):
            raise AssertionError()
        for key in set(doc) - {"records", "rechecked"}:
            if not (doc[key] == fresh[key]):
                raise AssertionError()

        def flatten(dataset):
            return sorted(dataset["records"] + dataset["rechecked"], key=lambda row: row["start"])

        changed, aliases = [], defaultdict(set)
        token = r'17h[0-9a-f]{16}E(?:\.llvm\.\d+)?'
        for old, new in zip(flatten(doc), flatten(fresh), strict=True):
            a = old["start"]
            if not (a == new["start"]):
                raise AssertionError()
            prev = old.get("prior_id")
            current = new.pop("prior_id", None)
            if current != prev:
                if not (current == registry[a]["id"] and old["dependency"]):
                    raise AssertionError()
                changed.append([a, prev, current])
            if prev is not None:
                new["prior_id"] = prev
            left, right = (json.dumps(d, sort_keys=True) for d in (old, new))
            if not (re.sub(token, "@", left) == re.sub(token, "@", right)):
                raise AssertionError(hex(a))
            for x, y in zip(re.findall(token, left), re.findall(token, right), strict=True):
                if x != y:
                    aliases[x].add(y)
        metadata[tag] = dict(compiler_sha256=digest(code), registry_moves=changed,
                             suffixes={k: sorted(v) for k, v in aliases.items()})
        print(tag, len(code), digest(code), "changed suffixes", len(aliases), "prior ids", len(changed))
    return metadata


def main():
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("registry", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    image = load_image()
    if not (digest(image.blob) == TARGET and digest(args.registry.read_bytes()) == BASE):
        raise AssertionError()
    old = {w["start"]: w for w in json.loads(args.registry.read_bytes())["windows"] if w["target"] == "node115"}
    docs = {tag: json.loads((packet(tag) / "records.json").read_bytes()) for tag in KINDS}
    if not (all(doc["target_sha256"] == TARGET for doc in docs.values())):
        raise AssertionError()
    bindings = external(image)
    plans = dict(parents(args.build, docs, bindings))
    if not (len(plans) == 38):
        raise AssertionError()
    links, anchors = predict(image, plans, bindings)
    rows, previous, code, totals, roles = common["evaluate"](image, docs, old, plans.values())
    methods = Counter(f["method"] for r in rows for f in r["plan"] if f.get("predicted") == f["observed"])
    print("placed", dict(methods))
    for r in rows:
        for field in r["plan"]:
            if "predicted" in field and field["predicted"] != field["observed"]:
                print("rejected", hex(r["start"]), field["role"], hex(field["predicted"]), hex(field["observed"]))
    if not (methods == {"peer": 39, "external": 80, "shape": 42, "data": 25}):
        raise AssertionError()
    if not (totals == dict(bytes=25060, before=24085, after=24786, placed=186,
                          remaining=79, exact=4, improved=38, wrong=1)):
        raise AssertionError()
    metadata = replay(args.build, image, docs, old)
    report = dict(target_sha256=TARGET, base_sha256=BASE, records=rows, anchors=anchors, links=links,
                  totals=totals, roles=roles, methods=methods)
    for name, data in [("comparison.json", encode(report)), ("previous.json", encode(previous)),
                       ("metadata.json", encode(metadata)), ("placed.bin", bytes(code))]:
        print(digest(data), name)
        if args.output:
            args.output.mkdir(exist_ok=True, parents=True)
            (args.output / name).write_bytes(data)
        else:
            if not ((HERE / name).read_bytes() == data):
                raise AssertionError()


if __name__ == "__main__":
    main()
