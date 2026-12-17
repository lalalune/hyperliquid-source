"""Select, verify and register one batch of rematched node #115 functions."""
import collections, hashlib, json, re
from pathlib import Path
import names as N
import target as T
from byte_progress import compare, load_registry, require
from byte_windows_io import replace_windows
MIN_LITERAL = 24
GENERIC = re.compile(r"<[&*(\[]*(mut )?[A-Z][A-Z0-9]?\b|, [A-Z][A-Z0-9]?[,>]|drop_in_place|^serde_core::(de|ser)::[A-Z]\w+::")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def first_party(symbol, harness, modes, types, named):
    """Component of a function that belongs to a harness crate, from registered windows of the same type, crate or packet."""
    name = N.plain(symbol)
    seen = collections.Counter()
    for word in named[:1] or re.findall(r"for [\w:]*?(\w+)(?:<[^>]*>)?>", name)[:1] + re.findall(r"^<+[\w:]*?(\w+)(?:<[^>]*>)? as ", name)[:1]:
        seen.update(types.get(word, {}))
    if seen:
        return seen.most_common(1)[0][0]
    c = N.crate(symbol)
    if c in N.FIRST:
        return N.FIRST[c]
    if c and c.startswith("deps_"):
        return "action-wire"
    mode = modes.get(harness.split("/")[0])
    return mode.most_common(1)[0][0] if mode else None


def precedents(windows):
    """First-party components by packet, and by type name in the label."""
    modes, types = collections.defaultdict(collections.Counter), collections.defaultdict(collections.Counter)
    for w in windows:
        if "dependency" in w:
            continue
        m = re.search(r"work-items/([^/]+)", w["evidence"])
        if m:
            modes[m[1]][w["component"]] += 1
        for word in set(re.findall(r"(?:alt_state_decode|alt_trading_json_decode|deps_\w+|node115_\w+)(?:::\w+)*::([A-Z]\w+)", w["label"])):
            types[word][w["component"]] += 1
    return modes, types


def owner(symbol, harness, modes, types, known, named):
    c = N.crate(symbol)
    if c in N.STD:
        return "foundation", N.STD[c]
    if c in known:
        return "foundation", "vendored-crates"
    comp = first_party(symbol, harness, modes, types, named)
    return (comp, None) if comp else None


def node_types(references):
    """Type names that the node itself prints from the data this function refers to ("struct X with N elements")."""
    out = []
    for _, _, va in references:
        for text in (T.texts(va) if va else [])[:1]:
            m = re.match(r"(?:struct variant|tuple variant|tuple struct|unit struct|struct|enum) (\w+)", text)
            if m and m[1] != "variant" and m[1] not in out:
                out.append(m[1])
    return out


def private(references):
    """True if the function refers to a panic location in the node's own source."""
    for _, _, va in references:
        place = T.location(va) if va else None
        if place and not re.search(r"z_vendor/|z_forks/|/rustc/|^library/|\.cargo/|^/rust/", place[0]):
            return True
    return False


def describe(symbol, counts, real, types, references, first):
    """Label text. A type argument is named only if nothing contradicts it and the references settle it."""
    name = N.plain(symbol)
    clear = not counts.get("!")
    if name.startswith("core::ptr::drop_in_place"):
        sure = clear and real and not counts.get("?") and not counts.get("~")
        return name if sure else "core::ptr::drop_in_place, type not identified"
    if first:
        mine = (re.findall(r"for [\w:]*?(\w+)(?:<[^>]*>)?>", name)[:1] or re.findall(r"^<+[\w:]*?(\w+)(?:<[^>]*>)? as ", name)[:1] or [""])[0]
        if mine in types or any(m == "=" and w.startswith("data") and mine and mine in w for m, w, _ in references):
            return name
        if types:
            return "%s, stand-in for node type %s" % (name, "/".join(types[:3]))
        return name + ", type name not confirmed"
    return name if clear and real else name + (", type not identified" if not clear else ", references unconfirmed")


def select(packet, patterns, prefix, excluded=(), limit=None, harnesses=None):
    import pick
    hits, votes, rows = pick.load(patterns)
    windows = [w for w in load_registry(T.ROOT)["windows"] if w["target"] == "node115"]
    label = {w["start"]: w["label"] for w in windows}
    own = {w["start"] for w in windows if w["id"].startswith(prefix)}
    free = T.free([w for w in windows if w["start"] not in own])
    partial = {}
    for w in json.loads((T.ROOT / "research/catalogue/byte-coverage.json").read_bytes())["windows"]:
        if w["target"] == "node115" and not w["relocation_qualified"]:
            partial[w["start"]] = w["id"]
    live = {w["start"]: w for w in windows}
    partial = {a: live[a] for a, i in partial.items() if a in live and live[a]["id"] == i and live[a]["end"] == T.FDE.get(a)}
    mine = re.compile(r"RE-002-node115-(harness-rematch-\d+|partial-sibling-bodies|pretty-pair-writers)/")
    partial = {a: w for a, w in partial.items() if not mine.search(json.dumps(w.get("source")))}  # the coverage file can lag behind
    stored = {}
    for w in windows:
        s = w["source"]
        if not w["id"].startswith(prefix):
            stored.setdefault(s["body_sha256"], (s["path"], s["encoding"], s.get("offset", 0)))
    modes, types = precedents(windows)
    skipped, blob, offsets, records = collections.Counter(), bytearray(), {}, []
    rel = packet.relative_to(T.ROOT).as_posix()
    for a in sorted(set(free) | set(partial)):
        end = T.FDE[a]
        cands = [h for h in hits.get(a, ()) if h["literal"] >= MIN_LITERAL and (harnesses is None or h["harness"] in harnesses)]
        if not cands:
            if any(h["literal"] < MIN_LITERAL for h in hits.get(a, ())):
                skipped["fewer than 24 literal bytes"] += 1
            continue
        if a in excluded:
            skipped["claimed by another task"] += 1
            continue
        _, h, sites, n, real = pick.choose(a, cands, votes, label)
        symbol = h["names"][0]
        refs = [(m, w, v) for (m, w), (_, _, v) in zip(sites, h["sites"])]
        named = node_types(refs)
        who = owner(symbol, h["harness"], modes, types, pick.KNOWN, named)
        if who and who[1] and private(refs):
            skipped["dependency function with a location in first-party source"] += 1
            continue
        if who and not who[1] and not real and not named:
            skipped["harness function without a settled reference"] += 1
            continue
        if a in partial and ("dependency" not in partial[a] or partial[a]["component"] != "foundation"):
            who = partial[a]["component"], partial[a].get("dependency")  # an established owner stays
        if who is None:
            skipped["owner of the harness function unknown"] += 1
            continue
        if n["!"] and not GENERIC.search(N.plain(symbol)):
            skipped["not generic and a reference names something else"] += 1
            continue
        if who[1] and h["literal"] < 64 and not GENERIC.search(N.plain(symbol)) and n["="] < len(sites):
            skipped["short concrete function with an open reference"] += 1
            continue
        target = T.D[a + T.SH:end + T.SH]
        rels = [dict(offset=o, width=4, kind=k, addend=add, **({"relaxation": r} if r else {})) for o, k, add, r in h["rels"]]
        res = compare(h["body"], target, rels)
        require(res["relocation_qualified"], "comparison")
        digest = sha(h["body"])
        if digest in stored:
            src = stored[digest]
        else:
            if digest not in offsets:
                offsets[digest] = len(blob)
                blob += h["body"]
            src = (rel + "/bodies.bin", "binary", offsets[digest])
        records.append(dict(
            id="%s%x" % (prefix, a), start=a, end=end, component=who[0], dependency=who[1],
            label="%s (0x%x): %d of %d references agree%s" % (describe(symbol, n, real, named, refs, who[1] is None), a, n["="] + n["~"], len(sites),
                                                              ", %d differ" % n["!"] if n["!"] else ""),
            symbol=symbol, harness=h["harness"], units=h["units"], source_path=src[0], source_encoding=src[1], source_offset=src[2],
            source_body_sha256=digest, target_body_sha256=sha(target), literal_bytes=h["literal"], raw_equal_bytes=res["raw_equal_bytes"],
            replaces=partial[a]["id"] if a in partial else None,
            references=[[m, w[:200], v] for m, w, v in refs], node_types=named, relocations=rels))
        if limit and len(records) >= limit:
            break
    doc = dict(target_sha256="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", bodies_sha256=sha(bytes(blob)),
               skipped=dict(sorted(skipped.items())), records=records)
    (packet / "bodies.bin").write_bytes(bytes(blob))
    (packet / "census.json").write_text(json.dumps(doc, separators=(",", ":")) + "\n")
    return doc


def source(record, cache={}):
    p = record["source_path"]
    if p not in cache:
        d = (T.ROOT / p).read_bytes()
        cache[p] = bytes.fromhex(d.decode()) if record["source_encoding"] == "hex" else d
    body = cache[p][record["source_offset"]:record["source_offset"] + record["end"] - record["start"]]
    require(sha(body) == record["source_body_sha256"], "source digest")
    return body


def verify(packet, doc):
    """Recheck every stored record against the node: extent, digests, comparison and the address of every reference."""
    require(sha((packet / "bodies.bin").read_bytes()) == doc["bodies_sha256"], "bodies digest")
    total, end = collections.Counter(), 0
    for r in doc["records"]:
        a, b = r["start"], r["end"]
        require(a >= end and T.FDE.get(a) == b, "complete disjoint FDE")
        end = b
        target = T.D[a + T.SH:b + T.SH]
        res = compare(source(r), target, r["relocations"])
        require(sha(target) == r["target_body_sha256"] and res["relocation_qualified"]
                and res["raw_equal_bytes"] == r["raw_equal_bytes"], "comparison")
        require(len(target) - 4 * len(r["relocations"]) >= r["literal_bytes"] >= MIN_LITERAL, "literal bytes")
        require(len(r["references"]) == len(r["relocations"]), "references")
        for (mark, what, va), x in zip(r["references"], r["relocations"]):
            require(va == T.dest(a, x["offset"], x["kind"], x["addend"], x.get("relaxation")), "reference address")
            if mark == "=" and what.startswith("location "):
                f, l, c = what[9:].rsplit(":", 2)
                got = T.location(va)
                require(got and (got[1], got[2]) == (int(l), int(c)) and got[0].endswith(f.split("/", 1)[1]), "panic location")
            total["references " + {"=": "equal", "~": "same function", "?": "open", "!": "different"}[mark]] += 1
        total.update(windows=1, bytes=b - a, raw_equal_bytes=r["raw_equal_bytes"], replaced=bool(r["replaces"]),
                     **{"windows " + (r["dependency"] or r["component"]): 1, "bytes " + (r["dependency"] or r["component"]): b - a})
    total["distinct bodies"] = len({r["source_body_sha256"] for r in doc["records"]})
    return dict(sorted(total.items()))


def windows(packet, doc):
    rel = packet.relative_to(T.ROOT).as_posix()
    out = []
    for i, r in enumerate(doc["records"]):
        w = dict(id=r["replaces"] or r["id"], component=r["component"], dependency=r["dependency"], target="node115", start=r["start"], end=r["end"],
                 label=r["label"], target_body_sha256=r["target_body_sha256"],
                 source=dict(path=r["source_path"], encoding=r["source_encoding"], offset=r["source_offset"], length=r["end"] - r["start"],
                             body_sha256=r["source_body_sha256"]),
                 source_kind="Rust 1.95.0 ThinLTO rebuild of a committed harness",
                 boundary_basis="Complete .eh_frame .text FDE, equal in length and in all bytes outside relocation fields",
                 evidence=rel + "/census.json",
                 relocations=dict(path=rel + "/census.json", pointer=["records", i, "relocations"]) if r["relocations"] else None)
        out.append({k: v for k, v in w.items() if v is not None})
    return out


def register(packet, prefix, shard):
    """Write the new windows to their own shard and replace partly equal windows in place."""
    doc = json.loads((packet / "census.json").read_bytes())
    verify(packet, doc)
    index_path = T.ROOT / "research/byte-windows.json"
    live = {w["id"]: w for w in load_registry(T.ROOT)["windows"]}
    rows = windows(packet, doc)
    new = [w for w in rows if w["id"].startswith(prefix)]
    spans = sorted((w["start"], w["end"]) for w in live.values() if w["target"] == "node115" and not w["id"].startswith(prefix))
    import bisect
    for w in new:
        i = bisect.bisect_left(spans, (w["end"],))
        require(not i or spans[i - 1][1] <= w["start"], "window taken: %x" % w["start"])
    swap = {w["id"]: w for w in rows if not w["id"].startswith(prefix)}
    for k, w in swap.items():
        old = live[k]
        w["prior_candidate"] = old["prior_candidate"] if old["evidence"] == w["evidence"] else old
    (T.ROOT / shard).write_text(json.dumps(dict(schema_version=1, windows=new), separators=(",", ":")) + "\n")
    index = json.loads(index_path.read_bytes())
    if shard not in index["shards"]:
        index["shards"].append(shard)
    rel = packet.relative_to(T.ROOT).as_posix()
    for f in ("bodies.bin", "census.json"):
        index["evidence_sha256"]["%s/%s" % (rel, f)] = sha((packet / f).read_bytes())
    index_path.write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False) + "\n")
    if swap:
        replace_windows(T.ROOT, swap, index["evidence_sha256"])
    print("registered", len(new), "new windows, replaced", len(swap))
