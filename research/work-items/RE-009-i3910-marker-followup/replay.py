"""Recheck real linked compiler records, their negative controls and the four-record holdout."""
import argparse
from collections import Counter
from copy import deepcopy
import gzip
from hashlib import sha256
from itertools import permutations
import json
from pathlib import Path
import struct
import sys

import numpy as np

import blind
from blind import require

HERE = Path(__file__).resolve().parent
PROBE = Path("research/work-items/RE-009-i3910-marker-reference")
FIXES = PROBE.parent / "RE-009-i3910-storage-reference-fixes"
MATRIX = {
    "old": ("natural", "untracked", "calibrated", "diagnostic"),
    "publish": ("natural",),
    "current": ("natural", "untracked", "calibrated", "diagnostic", "shift"),
    "repeat": ("natural",),
}


def read(folder):
    """Keep the complete original JSON objects. Each includes linked and compiler bytes."""
    result = {}
    for label, modes in MATRIX.items():
        base = folder / label / "results"
        data = {}
        for name in modes:
            data[name] = json.loads((base / (name + ".json")).read_text(encoding="utf-8"))
            if label != "old" or name == "diagnostic":
                data[name + ".link"] = json.loads((base / (name + ".link.json")).read_text(encoding="utf-8"))
        result[label] = data
    return result


def audit_layout(data, link):
    projection = blind.project(data)
    result = blind.choices(projection, link)
    require(result == json.loads((HERE / "blind.json").read_text(encoding="utf-8")), "filtered prediction")
    # The filtered prediction is complete before scoring the held-out fields.
    # Delete the four data records and their RELATIVE rows entirely, then
    # replace the complete root bodies too. The projected inputs must agree.
    addrs = {int(x, 16) for x in result["predictions"].values()}
    image = blind.Image(data)
    damaged = bytearray(data)
    for start, size in blind.EXCLUDE.items():
        at = image._offset(".text", start)
        damaged[at:at + size] = b"\x90" * size
    for addr in addrs:
        at = image._offset(".data.rel.ro", addr)
        damaged[at:at + 24] = bytes([0xAA] * 24)
    rel = image.secs[".rela.dyn"]
    cleared = []
    for p in range(rel["offset"], rel["offset"] + rel["size"], 24):
        slot, kind, _ = struct.unpack_from("<QQq", data, p)
        if slot in addrs:
            require(kind == 8, "descriptor relocation")
            cleared.append(slot)
            damaged[p:p + 24] = bytes(24)
    require(len(set(cleared)) == len(cleared) == 4, "record census")
    require(blind.project(bytes(damaged)) == projection, "hidden bytes affected projection")
    print("PASS masking every caller, four 24-byte data records and four RELA entries")
    return result


def reveal(target, prediction):
    """Only this phase consumes the measured operands, Locations and other reference rows."""
    expected = {}
    for key, slot in prediction["predictions"].items():
        start, field = [int(x, 16) for x in key.split("+")]
        expected[key] = start + field + 4 + struct.unpack("<i", target.read(start + field, 4))[0]
        require(hex(expected[key]) == slot, "predicted operand")
    slots = set(expected.values())
    refs = {s: [] for s in slots}
    text = target.elf.secs[".text"]
    # Exhaustive disp32 scan, including all unaligned four-byte starts.
    # The operand must end at the end of an instruction.
    for begin in range(0, text["size"] - 3, 1_000_000):
        n = min(text["size"] - 3 - begin, 1_000_000)
        base = text["address"] + begin
        block = np.ndarray(n, "<i4", buffer=target.elf.data,
                           offset=text["offset"] + begin, strides=(1,)).astype(np.int64)
        block += np.arange(base + 4, base + 4 + n)
        for slot in slots:
            refs[slot].extend(base + int(i) for i in np.flatnonzero(block == slot))
    outside = {int(r["lea"], 16) + 3 for r in prediction["calls"] if r["drops_error"]}
    hub = []
    for slot in sorted(slots):
        observed = target.location(slot)
        path, line, col = observed
        if path == "db/src/db_hub.rs":
            hub.append(slot)
        named = {sum(int(k, 16) for k in key.split("+")) for key, val in expected.items() if val == slot}
        require(set(refs[slot]) == named | (outside if len(named) == 2 else set()), "PC-relative use census")
        require(slot not in target.node.pointer.values(), "RELATIVE alias")
        packed = struct.pack("<II", line, col)
        binary = target.elf.data
        off = target.elf._offset(".data.rel.ro", slot) + 16
        require(binary.find(packed) == off == binary.rfind(packed), "packed duplicate")
        require(f"{path}:{line}:{col}".encode() not in binary, "textual duplicate")
        print(hex(slot), f"{path}:{line}:{col}", "1 packed pair, 0 textual, disp32 fields",
              " ".join(map(hex, refs[slot])))
    require(len(hub) == 3, "hub cluster")
    # Each permutation is compatible with the filtered input. The chosen
    # order is falsifiable only after reintroducing the target evidence.
    fields = [int(k.split("+")[1], 16) for k, v in expected.items() if v in hub]
    base = blind.NAMES["checkpoint_shard"]
    actual = target.elf.body(base, blind.EXCLUDE[base])
    scores = Counter()
    for order in permutations(hub):
        eq = [struct.pack("<i", dest - (base + pos + 4)) == actual[pos:pos + 4]
              for pos, dest in zip(fields, order, strict=True)]
        scores[sum(eq)] += 1
        print("Hub order", *map(hex, order), "disp32 matches", sum(eq))
    require(scores == Counter({3: 1, 1: 3, 0: 2}), "permutation check")


def compare_upstream(target, natural, calibrated, check):
    source = json.loads((FIXES / "records.json").read_text(encoding="utf-8"))
    require(source["target_sha256"] == blind.SHA, "fixes target")
    changed = Counter()
    for trial in source["windows"]:
        if trial["start"] not in blind.NAMES.values():
            continue
        new = dict(start=hex(trial["start"]), bytes=trial["bytes"],
                   sha256=trial["masked_body_sha256"], fields=trial["fields"])
        check.verify.check(target, new)
        for rows in (natural, calibrated):
            ours, = [r for r in rows["records"] if r["start"] == new["start"]]
            require(ours["sha256"] == new["sha256"], "upstream object body")
            for a, b in zip(ours["fields"], new["fields"], strict=True):
                require(all(a[k] == b[k] for k in ("offset", "to", "delta", "kind")), "fixes slot")
                if a["class"] != b["class"]:
                    changed[rows["mode"], a["class"], b["class"]] += 1
                if rows is calibrated and b["class"] == "location":
                    require(check.refs.path_tail(a["compiled"]["location"][0]) == b["compiled"]["location"][0]
                            and a["compiled"]["location"][1:] == b["compiled"]["location"][1:], "fixes Location")
    require(changed == Counter({("natural", "position", "location"): 5, ("natural", "code", "other"): 3,
                                ("calibrated", "code", "other"): 3}), "upstream class deltas")
    print("Fixes: five matching positions under calibration, three other callee differences")


def verify_variant(target, check, graph, mode, report):
    require(report["mode"] == mode and report["target"] == blind.SHA, "report scope")
    for row in report["records"]:
        check.verify.check(target, row)
    natural = graph["natural"]
    if mode == "natural":
        check.verify_natural(target, check.prior(target), report)
    elif mode == "untracked":
        check.verify_untracked(target, natural, report)
    elif mode == "calibrated":
        check.verify_calibrated(target, natural, report)
    elif mode == "diagnostic":
        check.compare(target, natural["records"], report)
        earlier = check.load(PROBE / "diagnostic.json")
        f, = [e for e in report["records"][0]["fields"] if e["class"] == "other"]
        require(f == earlier["field"], "diagnostic no longer fails")
        mask = [(at, 4) for at in f["compiled"]["fields"]]
        raw = check.refs.raw_equal.closure.masked(bytes.fromhex(report["helper"]), mask)
        require(sha256(raw).hexdigest() == f["compiled"]["sha256"], "wrong diagnostic")
    else:
        require(mode == "shift", "unknown mode")
        check.compare(target, natural["records"], report)
        trial = deepcopy(natural["records"])
        n = 0
        for r in trial:
            for f in r["fields"]:
                del f["candidates"], f["addend"]
                if f["class"] == "position":
                    f["compiled"]["location"][1] += 2
                    n += 1
        require(n == 5 and trial == report["records"], "unexpected whitespace effects")
    extracted = graph.get(mode + ".link")
    if extracted:
        require(extracted["image_sha256"] == report["image_sha256"], "extracted ELF")
        for name, root in extracted["callers"].items():
            if mode == "untracked":
                require(root["size"] == blind.EXCLUDE[blind.NAMES[name]] - 7, "untracked size")
                continue
            entry, = [e for e in report["links"] if int(e["start"], 16) == blind.NAMES[name]]
            require(root["address"] == entry["source"] and root["size"] == entry["size"], "link extent")
            for item in root["fields"]:
                at = item["offset"]
                edge, = [e for e in entry["edges"] if e["offset"] == at]
                require(edge["location"] == item["location"] and edge["to"] == item["address"]
                        and bytes.fromhex(entry["linked"])[at - 3:at + 4].hex() == item["lea"], "linked field")


def compare_links(matrix):
    graph = matrix["current"]
    require(matrix["publish"]["natural"] == graph["natural"], "current vs publish ELF")
    for mode in ("calibrated", "shift"):
        require(graph[mode]["image_sha256"] != graph["natural"]["image_sha256"], "same probe image")
        require([a["linked"] for a in graph[mode]["links"]] ==
                [a["linked"] for a in graph["natural"]["links"]], "changed caller bytes")
    for label in ("old", "publish", "repeat"):
        require(matrix[label]["natural"]["records"] == graph["natural"]["records"], "graph records")
    changes = []
    for a, b in zip(matrix["repeat"]["natural"]["links"], graph["natural"]["links"], strict=True):
        require(a["source"] == b["source"] and a["object"] == b["object"], "same-path inputs")
        for f, g in zip(a["edges"], b["edges"], strict=True):
            if f["operand"] != g["operand"]:
                require(f["symbol"] == g["symbol"] and "Timespec" in f["symbol"], "unexpected target")
                jump = int(g["to"], 16) - int(f["to"], 16)
                changes.append((a["start"], f["offset"], jump))
                print("Graph delta", a["start"], hex(f["offset"]), f["operand"], g["operand"],
                      f["to"], g["to"], f["symbol"])
    require(changes == [("0x1692ca0", i, 16) for i in (32, 409, 453)], "displacement changes")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--work", type=Path, help="read fresh build reports instead of the saved comparison")
    args = parser.parse_args()
    matrix = read(args.work) if args.work else json.loads(gzip.decompress((HERE / "reports.json.gz").read_bytes()))
    raw = Path("artifacts/node/115/hl-node").read_bytes()
    require(sha256(raw).hexdigest() == blind.SHA, "target")
    print(blind.SHA)
    if not args.work:
        require(matrix["current"]["natural.link"] == json.loads((HERE / "natural.link.json").read_text(encoding="utf-8")),
                "extraction mismatch")
    prediction = audit_layout(raw, matrix["current"]["natural.link"])
    del raw
    sys.path.insert(0, str(PROBE.resolve()))
    import check
    target = check.refs.Target()
    reveal(target, prediction)
    for label, modes in MATRIX.items():
        for mode in modes:
            graph = matrix[label]
            report = graph[mode]
            verify_variant(target, check, graph, mode, report)
            fields = sum(len(row["fields"]) for row in report["records"])
            print(label, mode, "objects", sum(a["raw_equal"] for a in report["links"]),
                  "linked", sum(a["linked_equal"] for a in report["links"]),
                  "classified", f"{check.accepted(report['records'])}/{fields}")
    for mode in ("natural", "untracked", "calibrated"):
        require(matrix["old"][mode]["records"] == check.load(PROBE / (mode + ".json"))["records"],
                "prior compiler classification")
    compare_links(matrix)
    here = matrix["current"]
    compare_upstream(target, here["natural"], here["calibrated"], check)
    check.diagnostic(target)
    check.controls(target, here["natural"])
    for r in here["calibrated"]["records"]:
        for field in r["fields"]:
            if (int(r["start"], 16), field["offset"]) in check.POSITIONS:
                bad = deepcopy(field)
                bad["compiled"]["location"][1] += 1
                require(check.refs.judge(target, int(r["start"], 16), bad) == "position", "shifted line")
    print("PASS all five line controls rejected. No inferred coordinate credited.")


if __name__ == "__main__":
    main()
