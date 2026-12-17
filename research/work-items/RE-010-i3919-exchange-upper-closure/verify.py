"""RE-010 #3919. Recheck upper exchange closure and direct calls into bracketed ranges."""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image
from byte_progress import digest, require

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "62fe650d5511418f728c99268d5384e4e148f543"
CLOSURE = HERE.parent / "RE-010-node115-exchange-closure/records.json"
MAPPED = HERE.parent / "RE-010-node115-exchange-mapped-inventory/inventory.tsv"
COLLECT = HERE.parent / "RE-010-i3919-exchange-spot-collect"
LOW = 0x3800000


def cohorts():
    closure = json.loads(CLOSURE.read_text())
    require(closure["target_binary"]["sha256"] == SHA, "closure target")
    locs = {int(r["va"], 16): (r["file"], r["line"], r["col"]) for r in closure["locations"]}
    groups = {}
    for key in ("exchange_location_fdes", "exchange_business_fdes"):
        for r in closure[key]:
            s = int(r["start"], 16)
            if s >= LOW:
                require(s not in groups, "duplicate closure FDE")
                groups[s] = ("closure", int(r["end"], 16), {int(x, 16) for x in r.get("locations", [])})
    require(len(groups) == 59, "upper closure")
    with MAPPED.open() as f:
        for r in csv.DictReader(f, delimiter="\t"):
            s = int(r["start_va"], 16)
            if s >= LOW and r["sources"] == "bracketed":
                require(s not in groups, "duplicate bracket")
                groups[s] = ("bracket", int(r["end_va"], 16), set())
    require(len(groups) == 112, "upper union")
    return groups, locs


def registry(groups):
    # The denominator is a historical question. Never silently substitute HEAD.
    def read(path):
        return json.loads(subprocess.check_output(["git", "show", f"{BASE}:{path}"], cwd=ROOT))
    index = read("research/byte-windows.json")
    result = {}
    for path in [None, *index["shards"]]:
        for w in (read(path) if path else index)["windows"]:
            s = w["start"]
            if w["target"] != "node115" or s not in groups:
                continue
            require(s not in result and w["end"] == groups[s][1], "duplicate or partial range")
            result[s] = {k: w[k] for k in ("id", "component", "target_body_sha256")}
            if "dependency" in w:
                result[s]["dependency"] = w["dependency"]
    return result


def decode(md, data, start, groups, locs):
    calls, refs = [], []
    consumed = 0
    for va, size, op, operands in md.disasm_lite(data, start):
        ins = data[va-start:va-start+size]
        consumed += size
        if op == "call" and size == 5 and ins[0] == 0xe8:
            dest = va + size + struct.unpack_from("<i", ins, 1)[0]
            if dest in groups and groups[start][0] != groups[dest][0]:
                calls.append([hex(va), hex(dest), ins.hex()])
        if op == "lea" and size == 7 and "rip" in operands:
            dest = va + size + struct.unpack_from("<i", ins, 3)[0]
            if dest in locs:
                refs.append([hex(va), hex(dest), ins.hex()])
    require(consumed == len(data), "incomplete decode")
    return calls, refs


def main(save):
    image = load_image(expected=SHA)
    groups, locs = cohorts()
    registered = registry(groups)
    print(HERE.name, "node115", SHA, "capstone", capstone.__version__)
    print("Registry", BASE, "including inline windows and all listed shards")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rows = []
    counts, sizes = Counter(), Counter()
    sources, targets, edges = set(), set(), []
    for s, (group, end, expected) in sorted(groups.items()):
        require(image.exact_fde(s) == (s, end), "FDE")
        at = image.offset(s)
        body = image.blob[at:at+end-s]
        calls, refs = decode(md, body, s, groups, locs)
        require({int(r[1], 16) for r in refs} == expected, "Location references")
        for va in expected:
            require(image.location(va, image.relative()) == locs[va], "Location source line or column")
        window = registered.get(s)
        if window:
            require(window["target_body_sha256"] == digest(body), "registry digest")
        owner = window.get("dependency", window["component"]) if window else "no exact range"
        counts[group, owner] += 1
        sizes[group, owner] += len(body)
        rows.append(dict(start=hex(s), end=hex(end), group=group, sha256=digest(body), window=window,
                         location_leas=refs, cross_group_calls=calls))
        if group == "closure":
            for site, dest, raw in calls:
                d = int(dest, 16)
                require(d not in registered, "unexpected registered bracket callee")
                sources.add(s)
                targets.add(d)
                edges.append((s, int(site, 16), d, raw))
    for key in sorted(counts):
        print(*key, counts[key], "ranges", sizes[key], "bytes")
    result = (len(sources), len(edges), len(targets), sum(groups[t][1]-t for t in targets))
    require(result == (7, 26, 15, 55042), "direct edge totals")
    print("closure callers, E8 sites, distinct open bracket callees, callee bytes", result)
    reverse = [r for r in rows if r["group"] == "bracket" and r["cross_group_calls"]]
    require(len(reverse) == 8 and all(int(r["start"], 16) in targets for r in reverse), "two-hop paths")
    require(sum(len(r["cross_group_calls"]) for r in reverse) == 12, "reverse edges")
    print("Eight of these 15 callees directly call closure functions at 12 sites")
    refs = [ref for r in rows for ref in r["location_leas"]]
    print("Location LEAs", len(refs), "distinct Locations", len({ref[1] for ref in refs}))
    # Redirect each caller to another real bracket FDE. Recheck decoded
    # destinations, without relying on SHA, image identity or call counts.
    for s, site, d, raw in edges:
        offset = image.offset(s)
        bad = bytearray(image.blob[offset:offset+groups[s][1]-s])
        alternate = min(targets - {d})
        struct.pack_into("<i", bad, site-s+1, alternate-site-5)
        changed, _ = decode(md, bytes(bad), s, groups, locs)
        require([hex(site), hex(d), raw] not in changed and
                any(a == hex(site) and b == hex(alternate) for a, b, _ in changed), "redirect control")
    print("Detected", len(edges), "alternate valid FDE redirects")
    proof = dict(target_sha256=SHA, registry_commit=BASE, rows=rows)
    path = HERE / "ranges.json"
    if save:
        path.write_text(json.dumps(proof, indent=2) + "\n")
    require(json.loads(path.read_text()) == proof, "range or site drift")

    # A bracket is not ownership. Rebuild the dependency control twice,
    # including the disambiguation of the two spot iterator layouts.
    require(registered[0x50f90b0]["dependency"] == "rust-core", "control attribution")
    replay = subprocess.check_output([sys.executable, str(COLLECT / "verify.py")], cwd=ROOT, text=True)
    require("rust-core try_process 0x50f90b0" in replay, "missing dependency replay")
    print(replay, end="")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    main(parser.parse_args().save)
