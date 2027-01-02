"""Recheck the seven unassigned direct targets in #3923 against Linux node #115."""
import argparse
from bisect import bisect_right
import csv
import hashlib
import multiprocessing
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
sys.path.insert(0, str(ITEMS / "RE-001-node115-function-owners"))
import decode

ORDER = 0x25DD010
SAMPLER = 0x5B2A130
LIBRARIES = {0x29F9300: "rayon", 0x3FD2880: "serde_json"}
GATES = {0x2D1D880: (0x2D1D600, 0x2C7E0B0),
         0x5185700: (0x5185480, 0x5617780),
         0x51866A0: (0x5185200, 0x5617BA0)}
TARGETS = {ORDER, SAMPLER, *LIBRARIES, *GATES}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def table(name, key):
    with (ITEMS / name).open() as stream:
        return {int(r[key], 16): r for r in csv.DictReader(stream, delimiter="\t")}


def candidates(image, spans):
    """Prefilter only. The subsequent instruction decode rejects hits inside operands."""
    base, offset, size, _ = image.sections[".text"]
    text = image.data[offset:offset + size]
    starts = sorted(spans)
    found = set(TARGETS)
    for hit in re.finditer(rb"[\xe8\xe9]", text):
        pos = hit.start()
        if pos + 5 > size:
            continue
        dest = base + pos + 5 + struct.unpack_from("<i", text, pos + 1)[0]
        if dest in TARGETS:
            i = bisect_right(starts, base + pos) - 1
            if i >= 0 and base + pos < spans[starts[i]][1]:
                found.add(starts[i])
    return [spans[va] for va in sorted(found)]


def extract(full=False):
    image = decode.Image()
    spans = {r[0]: r for r in decode.extents()}
    work = list(spans.values()) if full else candidates(image, spans)
    callers = {va: [] for va in TARGETS}
    records = {}
    chunks = (work[i:i + 500] for i in range(0, len(work), 500))
    with multiprocessing.Pool(3 if full else 1, decode._start) as pool:
        for batch in pool.imap(decode._decode, chunks):
            for va, end, _, _, calls, refs, _, _, complete in batch:
                for off, is_call, dest in calls:
                    if dest not in TARGETS or dest == va:
                        continue
                    site = va + off
                    data = image.read(".text", site, 5)
                    if data[0] not in (0xe8, 0xe9):
                        continue
                    require(complete and is_call == (data[0] == 0xe8), "caller decode")
                    require(site + 5 + struct.unpack_from("<i", data, 1)[0] == dest, "direct edge")
                    callers[dest].append((va, site, "call" if is_call else "jmp"))
                if va in TARGETS:
                    require(complete, "target decode")
                    locations = []
                    for off, kind, addr in refs:
                        loc = image.location(addr) if kind != "branch" else None
                        if loc:
                            name, line, col = loc
                            locations.append((va + off, name.split("/z_vendor/")[-1], line, col))
                    body = image.read(".text", va, end - va)
                    records[va] = (len(body), hashlib.sha256(body).hexdigest(), locations,
                                   {to for _, call, to in calls if call})
    return records, callers


def assign(va, incoming, locations, calls, evidence):
    paths = {path for _, path, _, _ in locations}
    if va in LIBRARIES:
        crate = LIBRARIES[va]
        require(paths and all(path.startswith(crate + "/src/") for path in paths), "crate locations")
        require(evidence["side"] == "dependency" and evidence["crates"] == crate, "crate review")
        return crate, "dependency"
    if va == ORDER:
        require({0x2402ED0, 0x2403980, 0x2D387E0, 0x2D38A40} <= incoming, "order writers")
        require({0x260DFE0, 0x260E230} <= calls, "relationships and client ID")
        require(evidence["set"] == "M" and "order core" in evidence["note"], "order inventory")
        return "orderbook", "inventory"
    if va == SAMPLER:
        require(any(path == "node/src/group_and_seq_sampler.rs" and line == 169
                    for _, path, line, _ in locations), "sampler location")
        require(evidence["owner_under_rules"] == "node-runtime" and evidence["strength"] == "strong",
                "sampler rule")
        return "node-runtime", "own-location"
    require(incoming == set(GATES[va]), "gate and timed wrapper")
    require("l1/src/books.rs" in paths, "books accessor")
    require(evidence["lead"] == "l1-shared" and
            set(evidence["texts"].split("|")) == {f"caller:{a:#x}" for a in incoming}, "caller review")
    return "l1-shared", "lead"


def report(records, callers):
    serializers = table("RE-001-node115-l1-shared-binary-inventory/inventory.tsv", "start")
    for address in (0x2D1F980, 0x5188D10):
        item = serializers[address]
        require(item["decision"] == "owned" and item["rule"] == "R1" and
                "Hyperliquidity: spot_to_range ensure_order_bucket_guard" in item["evidence"],
                "Hyperliquidity field ownership")
    evidence = table("RE-006-i3915-orderbook-ownership-inventory/read.tsv", "start")
    evidence[ORDER] = table("RE-006-i3915-orderbook-function-inventory/inventory.tsv", "start_va")[ORDER]
    evidence[SAMPLER] = table("RE-001-node115-ownership-rules/effects.tsv", "address")[SAMPLER]
    deps = table("RE-001-node115-vendored-crates-owner-evidence/functions.tsv", "start_va")
    evidence.update({va: deps[va] for va in LIBRARIES})
    lines = ["start\tsize\towner\tbasis\tcaller:site:edge\tlocation_site:path:line:column\tbody_sha256"]
    for va in sorted(TARGETS):
        size, digest, locations, calls = records[va]
        edges = sorted(callers[va])
        owner, basis = assign(va, {a for a, _, _ in edges}, locations, calls, evidence[va])
        sites = ",".join(f"{a:#x}:{site:#x}:{kind}" for a, site, kind in edges)
        refs = ",".join(f"{a:#x}:{p}:{line}:{col}" for a, p, line, col in locations)
        lines.append(f"{va:#x}\t{size}\t{owner}\t{basis}\t{sites}\t{refs or '-'}\t{digest}")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--full", action="store_true", help="decode all .text FDEs without the byte prefilter")
    args = parser.parse_args()
    print(report(*extract(args.full)), end="")
