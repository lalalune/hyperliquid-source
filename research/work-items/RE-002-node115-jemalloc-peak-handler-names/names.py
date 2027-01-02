#!/usr/bin/env python3
"""Name the two identical jemalloc peak-event handler windows by link order.

verify             check the committed records against the shards, linked-comparison.json and sections.tsv
apply              write the labels of records.json into the window shards
rebuild DIR        build tikv-jemalloc-sys 0.6.1 in DIR and compare peak_event.pic.o with sections.tsv
"""
import collections, hashlib, json, re, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LINK = ROOT / "research/work-items/RE-002-node115-jemalloc-source-link/linked-comparison.json"
MANIFEST = ROOT / "research/work-items/RE-002-node115-vendor-census/gcc-jemalloc061"
SHARD = ROOT / "research/byte-windows/dep-native-libraries-02.json"
BODY = "d89ef6f13b2c2a942e34fbc32ebe9347cdedd25d6d2c4c2f04c1ab2e18b1dee8"
VERSION = "tikv-jemalloc-sys (0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7) "
UNIT = "peak_event.pic.o"
IDS = ("node115-vendor-63c2d50", "node115-vendor-63c2dd0")


def records():
    return json.loads(LINK.read_text())["records"]


def order_rule():
    """Within every object, the address order of linked functions follows their section index order."""
    by = collections.defaultdict(list)
    for r in records():
        b, = r["builds"]
        by[b["unit"]].append((r["start"], b["section_index"], b["symbol"]))
    bad = 0
    for rows in by.values():
        rows.sort()
        bad += sum(s2 <= s1 for (_, s1, _), (_, s2, _) in zip(rows, rows[1:]))
    return by, bad


def sections():
    rows = [l.split("\t") for l in (HERE / "sections.tsv").read_text().splitlines()]
    return {int(i): (s, int(n), h) for i, s, n, h in rows}


def derive():
    by, bad = order_rule()
    assert bad == 0, bad
    named = sorted(by[UNIT])
    sec = sections()
    assert {i: s for i, (s, _, _) in sec.items() if i in {x[1] for x in named}} == {i: s for _, i, s in named}
    out = []
    for w in json.loads(SHARD.read_text())["windows"]:
        if w["id"] not in IDS:
            continue
        before = [x for x in named if x[0] < w["start"]]
        after = [x for x in named if x[0] > w["start"]]
        lo = before[-1][1]
        hi = after[0][1] if after else max(sec) + 1
        gap = [i for i in sec if lo < i < hi]
        assert len(gap) == 1, (hex(w["start"]), gap)
        sym, size, digest = sec[gap[0]]
        assert size == w["end"] - w["start"] and digest == BODY == w["target_body_sha256"]
        out.append(dict(id=w["id"], start=w["start"], end=w["end"], section_index=gap[0], symbol=sym,
                        previous=before[-1][2], next=after[0][2] if after else None,
                        old_label=w["label"], label=VERSION + sym))
    return out, sum(len(v) for v in by.values()), len(by)


def verify():
    rows, n, units = derive()
    committed = json.loads((HERE / "records.json").read_text())["records"]
    windows = {w["id"]: w for w in json.loads(SHARD.read_text())["windows"]}
    for r, c in zip(rows, committed):
        assert {k: v for k, v in r.items() if k != "old_label"} == {k: v for k, v in c.items() if k != "old_label"}, c["id"]
        assert "one of 2 identical copies" in c["old_label"]
        assert windows[c["id"]]["label"] == c["label"], c["id"]
    assert len(rows) == len(committed) == 2 and len({r["symbol"] for r in rows}) == 2
    print("linked records:", n, "objects:", units, "section-order violations: 0")
    for r in committed:
        print(hex(r["start"]), hex(r["end"]), "section", r["section_index"], r["symbol"], "between", r["previous"], "and", r["next"])


def build():
    rows, _, _ = derive()
    (HERE / "records.json").write_text(json.dumps(dict(records=rows), indent=1) + "\n")


def apply():
    rows = {r["id"]: r["label"] for r in json.loads((HERE / "records.json").read_text())["records"]}
    raw = SHARD.read_text()
    top = json.loads(raw)
    assert json.dumps(top, separators=(",", ":")) + "\n" == raw
    for w in top["windows"]:
        w["label"] = rows.get(w["id"], w["label"])
    SHARD.write_text(json.dumps(top, separators=(",", ":")) + "\n")


def table(obj):
    out = subprocess.run(["readelf", "-sW", str(obj)], capture_output=True, text=True, check=True).stdout
    lines = []
    for line in out.splitlines():
        f = line.split()
        if len(f) == 8 and f[3] == "FUNC" and f[6].isdigit():
            body = subprocess.run(["objcopy", "-O", "binary", "--only-section=.text." + f[7], str(obj), "/dev/stdout"],
                                  capture_output=True, check=True).stdout
            lines.append((int(f[6]), f[7], len(body), hashlib.sha256(body).hexdigest()))
    return "".join(f"{i}\t{s}\t{n}\t{h}\n" for i, s, n, h in sorted(lines))


def rebuild(d):
    d = Path(d)
    crate = d / "crate"
    (crate / "src").mkdir(parents=True, exist_ok=True)
    for name in ("Cargo.toml", "Cargo.lock"):
        (crate / name).write_bytes((MANIFEST / name).read_bytes())
    (crate / "src/lib.rs").write_text("")
    subprocess.run(["cargo", "build", "--release", "--locked", "--manifest-path", str(crate / "Cargo.toml"),
                    "--target-dir", str(d)], check=True)
    objs = sorted(d.glob("release/build/tikv-jemalloc-sys-*/out/build/src/" + UNIT))
    assert len(objs) == 1, objs
    hdr = next(sorted(d.glob("release/build/tikv-jemalloc-sys-*/out/build/include/jemalloc/jemalloc.h"))).read_text()
    print(re.search("define JEMALLOC_VERSION .*", hdr).group(0))
    got = table(objs[0])
    print("sections.tsv reproduced:", got == (HERE / "sections.tsv").read_text())
    assert got == (HERE / "sections.tsv").read_text()


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "rebuild":
        rebuild(sys.argv[2])
    elif cmd == "table":
        sys.stdout.write(table(sys.argv[2]))
    else:
        dict(build=build, apply=apply, verify=verify)[cmd]()
