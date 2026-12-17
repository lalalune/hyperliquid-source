#!/usr/bin/env python3
"""Assign the two registered socket2 keepalive helpers to a socket2 release through their callers.

verify   recompute records.json from the captured binary and check it and the shard labels
build    write records.json
apply    write the labels of records.json into the shard
"""
import bisect, hashlib, json, re, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import unwind_index  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = ROOT / "research/byte-windows/dep-other.json"
HELPERS = (0x5c68520, 0x5c68610)
PATH = re.compile(rb"(?:/home/ubuntu/hl/code_Mainnet/)?(?:z_vendor/(socket2-[0-9.]+)/src/[a-z_/]+[.]rs|z_forks/(hyper-fork)/src/[a-z_/]+[.]rs|z_vendor/(hyper-[0-9.]+)/src/[a-z_/]+[.]rs)")
LEA = re.compile(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")


def load():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert hashlib.sha256(data).hexdigest() == TARGET
    secs, entries = unwind_index(data)
    text = next(s for s in secs if s["name"] == ".text")
    rela = next(s for s in secs if s["name"] == ".rela.dyn")
    rel = {}
    for k in range(0, rela["size"], 24):
        o, info, add = struct.unpack_from("<QQq", data, rela["offset"] + k)
        if info & 0xffffffff == 8:
            rel[o] = add
    return data, entries, text, rel


def locations(data, rel):
    """Panic Location records (file pointer, length, line, column) whose file names a socket2 or hyper source."""
    out = {}
    for field, add in rel.items():
        m = PATH.match(data, add, add + 120)
        if not m or m.start() != add:
            continue
        crate = next(g for g in m.groups() if g).decode()
        length, line, col = struct.unpack_from("<QII", data, field + 8 - 0x2000)
        if length == m.end() - add:
            out[field] = (crate, data[add:add + length].decode(), line)
    return out


def scan(data, entries, text, rel):
    starts = [e["start"] for e in entries]
    upper = {e["start"]: e["next_index_upper_bound"] for e in entries}
    locs = locations(data, rel)
    body = data[text["offset"]:text["offset"] + text["size"]]
    refs, calls = {}, {h: [] for h in HELPERS}
    for m in LEA.finditer(body):
        i = m.start()
        va = text["address"] + i
        tgt = va + 7 + struct.unpack_from("<i", body, i + 3)[0]
        if tgt in locs:
            f = starts[bisect.bisect_right(starts, va) - 1]
            refs.setdefault(f, set()).add(locs[tgt])
    for m in re.finditer(rb"[\xe8\xe9]", body):
        i = m.start()
        if i + 5 > len(body):
            continue
        va = text["address"] + i
        tgt = va + 5 + struct.unpack_from("<i", body, i + 1)[0]
        if tgt in calls:
            calls[tgt].append((va, starts[bisect.bisect_right(starts, va) - 1]))
    rows = []
    for h in HELPERS:
        assert h in upper and 227 <= upper[h] - h < 227 + 16
        sites = calls[h]
        callers = sorted({f for _, f in sites})
        crates = sorted({c for f in callers for c, _, _ in refs.get(f, ())})
        socket2 = [c for c in crates if c.startswith("socket2-")]
        rows.append(dict(start=h, end=h + 227, call_sites=[hex(v) for v, _ in sites], callers=[hex(f) for f in callers],
                         caller_locations=sorted("%s:%d" % (p, l) for f in callers for _, p, l in refs.get(f, ())),
                         socket2=socket2, release=socket2[0][len("socket2-"):] if len(socket2) == 1 else None))
    return rows, refs


def label(r):
    owners = sorted({p.split("/src/")[0].split("/")[-1] for p in (x.rsplit(":", 1)[0] for x in r["caller_locations"]) if "socket2" not in p})
    text = "socket2 (%s) sys::set_tcp_keepalive at %s; only caller %s" % (r["release"], hex(r["start"]), ", ".join(r["callers"]))
    return text + (" (%s)" % ", ".join(owners) if owners else "")


def build():
    rows, _ = scan(*load())
    for r in rows:
        r["label"] = label(r)
    (HERE / "records.json").write_text(json.dumps(dict(target_sha256=TARGET, records=rows), indent=1) + "\n")


def apply():
    labels = {r["start"]: r["label"] for r in json.loads((HERE / "records.json").read_text())["records"]}
    raw = SHARD.read_text()
    top = json.loads(raw)
    assert json.dumps(top, separators=(",", ":")) + "\n" == raw
    for w in top["windows"]:
        if w.get("target") == "node115" and w["start"] in labels:
            assert w["id"].startswith("node115-socket2-keepalive-")
            w["label"] = labels[w["start"]]
    SHARD.write_text(json.dumps(top, separators=(",", ":")) + "\n")


def verify():
    rows, refs = scan(*load())
    committed = json.loads((HERE / "records.json").read_text())["records"]
    windows = {w["start"]: w for w in json.loads(SHARD.read_text())["windows"] if w.get("target") == "node115"}
    for r, c in zip(rows, committed):
        r["label"] = label(r)
        assert r == c, (r, c)
        assert windows[c["start"]]["label"] == c["label"] and windows[c["start"]]["end"] == c["end"]
    assert len(committed) == 2 and sorted(r["release"] for r in committed) == ["0.4.10", "0.5.7"]
    socket2_users = sorted(f for f, s in refs.items() if any(c.startswith("socket2-") for c, _, _ in s))
    print("functions that reference a socket2 panic location:", ", ".join(hex(f) for f in socket2_users))
    for f in socket2_users:
        print(" ", hex(f), sorted("%s:%d" % (p, l) for _, p, l in refs[f]))
    for c in committed:
        print(hex(c["start"]), "release", c["release"], "call sites", c["call_sites"], "callers", c["callers"])


if __name__ == "__main__":
    dict(build=build, apply=apply, verify=verify)[sys.argv[1]]()
