#!/usr/bin/env python3
"""Replace "one of N identical bodies" jemalloc labels by the function at each address.

build   write records.json and ctl-tree.tsv from the labels as they stood before the correction
apply   write the corrected labels into the window shards
verify  derive the names again and compare with the committed files and the shards
"""
import hashlib, json, re, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LINK = ROOT / "research/work-items/RE-002-node115-jemalloc-source-link/linked-comparison.json"
SHARDS = [ROOT / "research/byte-windows" / n for n in ("dep-native-libraries-01.json", "dep-native-libraries-02.json")]
RELA, RELA_SIZE = 0x6be8, 0x163cc8
RELRO, TEXT, RODATA_END = range(0x63f3c20, 0x64df248), range(0x1419300, 0x63f0a00), 0xb9ea40
NODE = 40  # struct ctl_named_node_s: bool named, const char *name, size_t nchildren, children, ctl
VERSION = "tikv-jemalloc-sys (0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7) "
# jemalloc abbreviates these two C names: CTL(lg_prof_sample) and CTL(opt_prof_time_res).
SPELLING = {".prof.lg_sample": "lg_prof_sample_ctl", ".opt.prof_time_resolution": "opt_prof_time_res_ctl"}


def ctl_tree():
    """Handler address to dotted control name, read from relocated ctl_named_node_t arrays."""
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert hashlib.sha256(data).hexdigest() == TARGET
    rel = {o: a for o, i, a in struct.iter_unpack("<QQq", data[RELA:RELA + RELA_SIZE]) if i & 0xffffffff == 8 and o in RELRO}
    word = lambda va: struct.unpack_from("<Q", data, va - 0x2000)[0]
    nodes, parent = {}, {}
    for field, name in rel.items():
        n = field - 8
        if not (0 < name < RODATA_END and n in RELRO and n + NODE <= RELRO.stop and n not in rel and word(n) == 1):
            continue
        count, children, handler = word(n + 16), rel.get(n + 24), rel.get(n + 32)
        text = data[name:data.index(0, name)]
        if n + 16 in rel or not re.fullmatch(rb"[a-z0-9_]*", text):
            continue
        if (children is None) != (count == 0) or count > 200 or (children is None and handler is None):
            continue
        if handler is not None and handler not in TEXT or children is not None and children not in RELRO:
            continue
        nodes[n] = (text.decode(), children, count, handler)
    for n, (_, children, count, _) in nodes.items():
        for k in range(count):
            if children + NODE * k in nodes:
                parent[children + NODE * k] = n
    out = {}
    for n, (_, _, _, handler) in nodes.items():
        parts, p = [], n
        while p is not None:
            parts.append(nodes[p][0])
            p = parent.get(p)
        if handler is not None:
            out.setdefault(handler, []).append(".".join(reversed(parts)))
    return {a: sorted(p) for a, p in out.items()}


def symbols():
    out = {}
    for r in json.loads(LINK.read_text())["records"]:
        name, = {b["symbol"] for b in r["builds"]}
        out[r["start"]] = (r["end"], name)
    return out


def agrees(name, path):
    return SPELLING.get(path) == name if path in SPELLING else name.endswith(path.split(".")[-1] + "_ctl")


def load(path):
    raw = path.read_text()
    top = json.loads(raw)
    assert json.dumps(top, separators=(",", ":")) + "\n" == raw
    return top


def build():
    names, tree, rows = symbols(), ctl_tree(), []
    for shard in SHARDS:
        for w in load(shard)["windows"]:
            if "jemalloc" in w["label"] and re.search(r"one of \d+ identical", w["label"]) and w["start"] in names:
                end, name = names[w["start"]]
                assert end == w["end"] and ROOT / w["evidence"] == LINK
                rows.append(dict(id=w["id"], start=w["start"], end=end, symbol=name, controls=tree.get(w["start"], []),
                                 old_label=w["label"], label=VERSION + name))
    rows.sort(key=lambda r: r["start"])
    (HERE / "records.json").write_text(json.dumps(dict(target_sha256=TARGET, records=rows), indent=1) + "\n")
    (HERE / "ctl-tree.tsv").write_text(tsv(names, tree))


def tsv(names, tree):
    return "".join(f"{a:#x}\t{names[a][1]}\t{p}\n" for a in sorted(tree) if a in names for p in tree[a])


def apply():
    rows = {r["id"]: r["label"] for r in json.loads((HERE / "records.json").read_text())["records"]}
    for shard in SHARDS:
        top = load(shard)
        for w in top["windows"]:
            w["label"] = rows.get(w["id"], w["label"])
        shard.write_text(json.dumps(top, separators=(",", ":")) + "\n")


def verify():
    names, tree = symbols(), ctl_tree()
    rows = json.loads((HERE / "records.json").read_text())["records"]
    windows = {w["id"]: w for s in SHARDS for w in load(s)["windows"]}
    handlers = [a for a in tree if a in names]
    for a in handlers:
        for path in tree[a]:
            assert agrees(names[a][1], path), (hex(a), path)
    swapped = sum(agrees(names[a][1], p) for a, b in zip(handlers, handlers[1:] + handlers[:1]) for p in tree[b])
    for r in rows:
        assert (r["end"], r["symbol"]) == names[r["start"]] and r["controls"] == tree.get(r["start"], [])
        w = windows[r["id"]]
        assert (w["start"], w["end"], w["label"]) == (r["start"], r["end"], r["label"]) and r["label"] == VERSION + r["symbol"]
    assert (HERE / "ctl-tree.tsv").read_text() == tsv(names, tree)
    old = sum(not re.search(r"(^|[ .])" + re.escape(r["symbol"]) + r"( |$)", r["old_label"]) for r in rows)
    print("control tree handlers found in the source link:", len(handlers), "all names agree")
    print("control: handlers shifted by one entry, names that still agree:", swapped)
    print("corrected labels:", len(rows), "bytes:", sum(r["end"] - r["start"] for r in rows))
    print("of these confirmed by the control tree:", sum(bool(r["controls"]) for r in rows))
    print("old label named a different function:", old)


if __name__ == "__main__":
    dict(build=build, apply=apply, verify=verify)[sys.argv[1]]()
