"""Registry-wide AGENTS rule (h) census: windows that reuse one committed source body.

Two or more registered node #115 windows that name the same source body (same source path and
offset) claim that one compiled function describes each of them. Rule (h) allows that only when the
callees, jump tables and referenced data are equal. Every PC-relative relocation field (PC32, PLT32,
GOTPCREL, GOTPCRELX, REX_GOTPCRELX) of every such window is resolved from the authenticated node #115
bytes, and each window is compared with the group member at the lowest address (the reference).
Fields at the same offset with different destinations mean the shared source does not describe both.
Read only: it changes nothing in the registry. Static only; captured binaries are never executed.

    python3 research/work-items/RE-001-node115-shared-source-rule-h-census/census.py [--out census.json]
"""
import collections, hashlib, json, struct, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
from elf_index import sections

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
B = (ROOT / "artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(B).hexdigest() == SHA
SECS = [s for s in sections(B) if s["address"]]
PC_RELATIVE = (2, 4, 9, 41, 42)
_cache = {}


def sec_of(va):
    for s in SECS:
        if s["address"] <= va < s["address"] + s["size"]:
            return s
    return None


def rd32(va):
    s = sec_of(va)
    return struct.unpack_from("<i", B, s["offset"] + va - s["address"])[0]


def relocs_of(w):
    r = w.get("relocations")
    if r is None:
        return []
    if isinstance(r, list):
        return r
    d = _cache.get(r["path"])
    if d is None:
        d = _cache[r["path"]] = json.loads((ROOT / r["path"]).read_text())
    for k in r["pointer"]:
        d = d[k]
    return [d] if isinstance(d, dict) else d


def destinations(w):
    out = dict()
    for x in relocs_of(w):
        kind = x.get("kind", x.get("type"))
        if kind not in PC_RELATIVE:
            continue
        if x["offset"] in out:
            raise ValueError(f"duplicate relocation offset {x['offset']}")
        P = w["start"] + x["offset"]
        out[x["offset"]] = P + rd32(P)  # the addend is a property of the instruction, equal for equal source bytes
    return out


def registered_by_component(ws):
    c = collections.defaultdict(lambda: [0, 0])
    for w in ws:
        k = str(w.get("component")) + ("/" + w["dependency"] if w.get("dependency") else "")
        c[k][0] += 1
        c[k][1] += w["end"] - w["start"]
    return dict(sorted(c.items()))


def main():
    ws = [w for w in byte_progress.load_registry(str(ROOT))["windows"] if w.get("target") == "node115"]
    groups = collections.defaultdict(list)
    for w in ws:
        s = w.get("source") or dict()
        if "path" in s:
            groups[(s["path"], s.get("offset", 0), s.get("body_sha256"))].append(w)
    rows, grows = [], []
    stats = collections.Counter()
    for key, g in sorted(groups.items()):
        if len(g) < 2:
            continue
        g.sort(key=lambda w: w["start"])
        classes = collections.OrderedDict()
        for w in g:
            classes.setdefault(tuple(sorted(destinations(w).items())), []).append(w)
        stats["groups"] += 1
        stats["windows_in_groups"] += len(g)
        stats["windows_in_groups_bytes"] += sum(w["end"] - w["start"] for w in g)
        if len(classes) == 1:
            continue
        cls = sorted(classes.values(), key=lambda c: (len(c), 0x7fffffffffff - c[0]["start"]), reverse=True)
        largest = cls[0]
        others = [w for c in cls[1:] for w in c]
        stats["disagreeing_groups"] += 1
        stats["upper"] += len(g)
        stats["upper_bytes"] += sum(w["end"] - w["start"] for w in g)
        stats["lower"] += len(others)
        stats["lower_bytes"] += sum(w["end"] - w["start"] for w in others)
        grows.append(dict(source=key[0], source_offset=key[1], members=len(g), classes=len(cls),
                          bytes=sum(w["end"] - w["start"] for w in g), bytes_outside_largest_class=sum(w["end"] - w["start"] for w in others),
                          largest_class=[w["id"] for w in largest], outside_largest_class=[w["id"] for w in others]))
        for w in g:
            rows.append(dict(id=w["id"], start=hex(w["start"]), bytes=w["end"] - w["start"], component=w.get("component"),
                             dependency=w.get("dependency"), source=key[0], source_offset=key[1],
                             promoted="prior_candidate" in w, in_largest_class=w in largest))

    def breakdown(field, only_outside):
        c = collections.defaultdict(lambda: [0, 0])
        for r in rows:
            if only_outside and r["in_largest_class"]:
                continue
            if field == "source":
                k = r["source"].split("/")[2] if r["source"].startswith("research/work-items/") else r["source"]
            else:
                k = str(r["component"]) + ("/" + r["dependency"] if r["dependency"] else "")
            c[k][0] += 1
            c[k][1] += r["bytes"]
        return dict(sorted(c.items()))
    summary = dict(node115_windows=len(ws), shared_source_groups=stats["groups"],
                   windows_in_shared_source_groups=[stats["windows_in_groups"], stats["windows_in_groups_bytes"]],
                   disagreeing_groups=stats["disagreeing_groups"],
                   upper_bound_windows_in_disagreeing_groups=[stats["upper"], stats["upper_bytes"]],
                   lower_bound_windows_outside_largest_class=[stats["lower"], stats["lower_bytes"]],
                   lower_bound_by_source_packet=breakdown("source", True),
                   lower_bound_by_component=breakdown("component", True),
                   registered_by_component=registered_by_component(ws))
    print(json.dumps(dict((k, v) for k, v in summary.items() if not k.startswith("lower_bound_by")), indent=1, sort_keys=True))
    if "--out" in sys.argv:
        doc = dict(target_sha256=SHA, summary=summary, groups=grows)
        Path(sys.argv[sys.argv.index("--out") + 1]).write_text(json.dumps(doc, indent=1, sort_keys=True) + chr(10))

if __name__ == "__main__":
    main()
