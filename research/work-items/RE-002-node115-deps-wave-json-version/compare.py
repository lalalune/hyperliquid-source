"""RE-002 #3929. Match emitted serde_json Location triples, preserving both set differences."""
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys
import tomllib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VERSIONS = ("142", "151", "154")


def extract(data, package):
    secs = {s["name"]: s for s in sections(data)}

    def read(name, a, n):
        s = secs[name]
        delta = a - s["address"]
        if not 0 <= delta <= s["size"] - n:
            return b""
        p = s["offset"] + delta
        return data[p:p+n]

    rela = secs[".rela.dyn"]
    entries = list(struct.iter_unpack("<QQq", read(".rela.dyn", rela["address"], rela["size"])))
    slots = {a for a, _, _ in entries}
    sites = defaultdict(list)
    for a, kind, dst in entries:
        if kind != 8 or a + 8 in slots or a + 16 in slots:
            continue
        row = read(".data.rel.ro", a, 24)
        if not row:
            continue
        _, n, line, col = struct.unpack("<QQII", row)
        if not (4 <= n <= 512 and 1 <= line <= 50000 and 1 <= col <= 5000):
            continue
        path = read(".rodata", dst, n)
        match = re.fullmatch(rb"(?:.*/)?" + re.escape(package.encode()) + rb"/src/([a-z0-9_/]+\.rs)", path)
        if match:
            sites[match[1].decode(), line, col].append(a)
    if not sites:
        raise ValueError(f"no sites for {package}")
    return [[*key, sorted(addresses)] for key, addresses in sorted(sites.items())]


def capture():
    probes = {}
    for version in VERSIONS:
        path = ROOT / f"work/target-deps/reader-{version}/release/location-probe"
        data = path.read_bytes()
        probes[version] = dict(elf_sha256=sha256(data).hexdigest(),
                               sites=extract(data, "serde_json-1.0." + version))
    return probes


def compare(target, probe):
    left, right = ({tuple(row[:3]) for row in rows} for rows in (target, probe))
    return dict(shared=sorted(left & right), target_only=sorted(left - right), probe_only=sorted(right - left))


def report(probes):
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if sha256(data).hexdigest() != NODE:
        raise ValueError("wrong node")
    target = extract(data, "z_vendor/serde_json")
    results = {}
    for version in VERSIONS:
        lock = (HERE / f"v{version}/Cargo.lock").read_bytes()
        pkg, = [p for p in tomllib.loads(lock.decode())["package"] if p["name"] == "serde_json"]
        if pkg["version"] != "1.0." + version:
            raise ValueError("unexpected lock")
        results[version] = dict(lock_sha256=sha256(lock).hexdigest(),
                                **compare(target, probes[version]["sites"]))
    return dict(target_sha256=NODE, target=target, probes=probes, results=results)


def normalized(rows):
    return [r[:3] for r in rows]


if __name__ == "__main__":
    path = HERE / "records.json"
    if sys.argv[1:] == ["--write"]:
        path.write_text(json.dumps(report(capture()), separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8")
    saved = json.loads(path.read_bytes())
    outcome = report(saved["probes"])
    if json.loads(json.dumps(outcome)) != saved:
        raise ValueError("record mismatch")
    if sys.argv[1:] == ["--built"]:
        for v, fresh in capture().items():
            if normalized(fresh["sites"]) != normalized(saved["probes"][v]["sites"]):
                raise ValueError("recompiled sites differ")
            print(v, "fresh ELF", fresh["elf_sha256"])
    print("node115", NODE, len(outcome["target"]), "distinct sites")
    for v, counts in outcome["results"].items():
        print(v, *(f"{key}={len(counts[key])}" for key in ("shared", "probe_only", "target_only")))
