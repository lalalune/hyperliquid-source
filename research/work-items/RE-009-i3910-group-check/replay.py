"""Verify the fresh six-build export without a compiler or external PR checkout."""
from collections import Counter
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import gzip
import json
import lzma
import struct
import sys

if not __debug__:
    raise RuntimeError("Run without Python optimization.")
sys.dont_write_bytecode = True
here = Path(__file__).resolve().parent
rebuild = Path(sys.argv[1]) if len(sys.argv) == 3 else None
logs = rebuild or here / "logs"
wi = (Path(sys.argv[2]) if rebuild else Path.cwd()) / "research/work-items"
sys.path[:0] = [str(wi / "RE-009-i3910-storage-reference-check"), str(wi / "RE-009-i3910-marker-reference")]
import verify, refs, linked
from refs import uc

MARKER = "0x1696b10"
FOUR = {"0x1692ca0", "0x1692ff0", MARKER, "0x1698c00"}
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BAD_LINKS = {("0x1560e30", 0xd1), ("0x1570bf0", 0xb9)}
blind = json.loads((wi / "RE-009-i3910-marker-followup/blind.json").read_bytes())["predictions"]


def eq(a, b):
    return sum(x == y for x, y in zip(a, b, strict=True))


def restore(frame):
    out = frame.copy()
    for field in ["cfa", "cie", "lsda"]:
        if out[field] is not None:
            out[field] = bytes.fromhex(out[field])
    return out


def inspect(target, row, record):
    verify.check(target, row)
    start = int(row["start"], 16)
    obj = bytes.fromhex(record["code"])
    elf = bytes.fromhex(record["linked"])
    raw = target.elf.body(start, row["bytes"])
    mask = [(f["offset"], 4) for f in row["fields"]]
    assert len(row["fields"]) == len(record["edges"])
    assert sha256(obj).hexdigest() == row["sha256"]
    assert obj == refs.raw_equal.closure.masked(raw, mask) == refs.raw_equal.closure.masked(elf, mask)
    assert eq(obj, raw) == record["object_equal"]
    assert eq(elf, raw) == record["linked_equal"]
    assert len(obj) - 4*len(mask) == record["unmasked"]
    frame = target.elf.frame(start)
    assert linked.frame(frame) == record["target_frame"]
    assert uc.cause(restore(record["frame"]), restore(record["target_frame"])) == record["unwind"]
    misses = set()
    for f, edge in zip(row["fields"], record["edges"], strict=True):
        at = f["offset"]
        assert at == edge["offset"]
        if "unverified" in edge:
            assert f["class"] == "other" and "RawMutex9lock_slow" in edge["unverified"]
            misses.add((row["start"], at))
            continue
        assert elf[at:at+4].hex() == edge["operand"]
        disp, = struct.unpack_from("<i", elf, at)
        assert int(record["start"], 16) + at + 4 + disp - f["delta"] == int(edge["slot"], 16)
        if "location" in edge:
            path, line, column = edge["location"]
            assert [refs.path_tail(path), line, column] == f["compiled"]["location"]
        if "section" in edge:
            assert f["class"] == "cell"
    return misses


def check(label, run, target, base):
    log = (logs / (label + ".log")).read_text(encoding="utf-8")
    normal = run["ordinary"]
    live = run["proof"]
    assert len(run["rows"]) == len(live) == 29
    assert run["ordinary_sha256"] + "  normal.elf" in log
    assert run["image_sha256"] + "  linked.elf" in log
    dropped = label not in {"consumer-exact", "dispatch"}
    assert set(live)-set(normal) == ({MARKER} if dropped else set())
    assert ("removing unused section" in log) == dropped
    if not dropped:
        assert run["ordinary_sha256"] == run["image_sha256"]
    misses, changes = set(), set()
    grades = Counter()
    for row, prior in zip(run["rows"], base["rows"], strict=True):
        key = row["start"]
        rec = live[key]
        assert row["symbol"] == rec["symbol"] and key == prior["start"]
        misses |= inspect(target, row, rec)
        assert rec["code"] == base["proof"][key]["code"]
        if key in normal:
            body = bytes.fromhex(normal[key]["linked"])
            mask = [(f["offset"], 4) for f in row["fields"]]
            assert bytes.fromhex(rec["code"]) == refs.raw_equal.closure.masked(body, mask)
            assert eq(body, target.elf.body(int(key,16), len(body))) == normal[key]["equal"]
        if label in {"unpadded", "indented"}:
            assert rec["linked"] == base["proof"][key]["linked"]
            assert normal.get(key) == base["ordinary"].get(key)
        for a, b in zip(row["fields"], prior["fields"], strict=True):
            if key in FOUR:
                grades[a["class"]] += 1
            if a == b:
                continue
            site = f"{key}+{a['offset']:#x}"
            assert site in blind and a["to"] == b["to"] == blind[site]
            assert a["class"] == "position" and b["class"] == "location"
            path, line, column = b["compiled"]["location"]
            if label == "unpadded":
                line -= 131 if path == "base/src/fu.rs" else 15
            else:
                column += 1
            assert a["compiled"] == {"location": [path, line, column]}
            changes.add(site)
    assert changes == (set(blind) if label in {"unpadded","indented"} else set())
    assert misses == BAD_LINKS and sum(grades.values()) == 77 and grades["cell"] == 6
    accepted = sum(grades[k] for k in refs.SAME)
    assert accepted == 71 - len(changes)
    assert Counter(r["unwind"] for r in live.values()) == {"equal":25,"padding":3,"call-site-ranges":1}
    markers = [live[k] for k in FOUR]
    show = [sum(r[k] for r in markers) for k in ["object_equal","linked_equal","unmasked"]]
    hub = {e["offset"]: int(e["to"],16) for e in live["0x1692ca0"]["edges"] if e["to"].startswith("0x")}
    descriptor = json.loads(((rebuild or here) / "layout.json").read_bytes())[label]
    assert [hex(hub[k]) for k in (0x24a,0x243)] == [descriptor["first"],descriptor["pair"]]
    assert hub[0x243] - hub[0x24a] == 160
    assert [hub[k]-hub[0x24a] for k in (0x24a,0x2cf,0x276)] == [0,24,48]
    assert live[MARKER]["edges"][1]["to"] == hex(hub[0x1e9])
    assert [loc[1:] for loc in descriptor["callers"]] == [[219,20],[219,49]]
    assert all(loc[0].endswith("library/std/src/sync/once.rs") for loc in descriptor["callers"])
    assert len(bytes.fromhex(descriptor["bytes"])) == 88
    assert "FnOnce" in descriptor["methods"][0][1][0] and "call_once_force" in descriptor["methods"][1][1][0]
    print(label, "ordinary", len(normal), "object/linked/nonfield", *show, "accepted", accepted, "of 77")
    return show


def rejected(action):
    try:
        action()
    except (ValueError, AssertionError, SystemExit):
        return
    raise AssertionError("corruption passed")


def main():
    target = refs.Target()
    assert sha256(target.elf.data).hexdigest() == SHA
    data = json.loads(lzma.decompress((here / "measurements.json.xz").read_bytes()))
    assert sorted(data) == ["consumer-exact", "direct", "dispatch", "exact", "indented", "unpadded"]
    if rebuild:
        fresh = {k: json.loads(gzip.decompress((rebuild/k/"measurement.json.gz").read_bytes())) for k in data}
        for k, run in fresh.items():
            assert run["rows"] == data[k]["rows"]
        data = fresh
    base = data["exact"]
    target_hub = next(r for r in base["rows"] if r["start"] == "0x1692ca0")
    target_addrs = {f["offset"]: int(f["to"],16) for f in target_hub["fields"] if f["to"].startswith("0x")}
    assert [target_addrs[o]-target_addrs[0x24a] for o in (0x24a,0x2cf,0x276,0x243)] == [0,24,48,72]
    historical = json.loads((wi/"RE-009-i3910-marker-reference/natural.json").read_bytes())
    previous = {f["offset"]: int(f["to"],16) for f in historical["links"][0]["edges"] if f["to"].startswith("0x")}
    assert previous[0x243]-previous[0x24a] == 264
    print("Debug gaps in bytes: #115 72, marker-reference 264, group 160")
    assert len(blind) == 5
    for name, run in data.items():
        n = check(name, run, target, base)
        if name == "dispatch" and not rebuild:
            assert n == [1501,1500,1485]
    if not rebuild:
        assert [sum(r[k] for r in base["proof"].values()) for k in ["object_equal","linked_equal","unmasked"]] == [13411,13495,13282]
    # Damage each Location and, separately, one linked operand.
    for site in blind:
        key, offset = site.split("+")
        row = next(r for r in base["rows"] if r["start"] == key)
        fake = deepcopy(row)
        f = next(f for f in fake["fields"] if f["offset"] == int(offset,16))
        f["compiled"]["location"][1] += 1
        rejected(lambda: verify.check(target, fake))
        fake_link = deepcopy(base["proof"][key])
        body = bytearray.fromhex(fake_link["linked"])
        body[int(offset,16)] ^= 1
        fake_link["linked"] = body.hex()
        rejected(lambda: inspect(target, row, fake_link))
    print("PASS 6 builds, 174 caller records, 10 damaged controls rejected")


if __name__ == "__main__":
    main()
