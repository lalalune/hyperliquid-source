"""Static replay of the four hub and open records and their negative builds."""
import argparse
from collections import Counter
from copy import deepcopy
import gzip
import json
from pathlib import Path
import struct

from capture import HERE, ROOT, OLD, MARKER, PCS, sha, refs, require, uc, verify, frame
from byte_progress import compare

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HISTORY = "90a4b20ea87220510c25e02d5b68985dbca5bd79a864c5224c66967359447342"
CASES = ("original", "selected", "shifted")
OWNED = "RE-009-i3910-owned-placement"
PLACED = {
    0x38b3ad0: (OWNED, 2058, 1212, "7cef23c85cdcebe99117d17c120fdf223f0a20ad3b5ed441fad5d73ed77fe62a"),
    0x44699c0: ("RE-009-i3910-storage-relocations-wave2", 1916, 536,
                "63f582b722a398c320ae980dacbeb7038ea94b2f1413aab247f6852e8d96fa7b"),
    0x4524660: (OWNED, 3270, 1147, "dc1e605f41e2852c1abf20beae609aadff947c84de7f227e46481758a04760bf"),
    0x4e33ef0: (OWNED, 4417, 949, "32a24e3f78903ddda834b8912a1cbf0733889fae92dcfd2773ed068d3c00d783"),
}


def load(folder):
    data = {}
    for case in CASES:
        group = []
        for name in sorted(PCS):
            path = folder / f"{case}-{name}.json"
            entry, = json.loads(path.read_bytes())
            require(entry["build"] == name, "link identity")
            group.append(entry)
        data[case] = group
    return data


def refuse(operation):
    try:
        operation()
    except (AssertionError, ValueError, SystemExit):
        return
    raise ValueError("corruption accepted")


def decode(node, base, code, field):
    """Follow a displacement from a previous placement, including its addend."""
    pos = field["offset"]
    slot = base + pos + 4 + struct.unpack_from("<i", code, pos)[0] - field["delta"]
    if field["kind"] == 9:
        require(node.section(slot) == ".got", "indirect target")
        to = node.imports.get(slot) or hex(node.node.pointer.get(slot, 0))
    else:
        to = node.plt.get(slot) or hex(slot)
    require(to == field["to"], f"prior placement at {base:#x}+{pos}")
    return hex(slot)


def mask(data, offsets, width=4):
    return refs.raw_equal.closure.masked(data, [(p, width) for p in offsets])


def unframe(record):
    result = dict(record, types=tuple(record["types"]))
    for k in ("cfa", "cie", "lsda"):
        result[k] = bytes.fromhex(record[k])
    return result


def code_check(ref, live):
    n, addresses = ref["size"], ref["fields"]
    raw = bytes.fromhex(live)
    require(len(raw) == n and sha(mask(raw, addresses)) == ref["sha256"], "linked callee")
    return raw


def child(node, field, edge):
    code = code_check(field["compiled"], edge["callee"])
    at = int(field["to"], 16)
    n = node.elf.fdes[at]["end"] - at
    body = node.elf.body(at, n)
    fields = field["compiled"]["fields"]
    delta = None
    if len(code) == n:
        before, after = mask(code, fields), mask(body, fields)
        delta = [j for j, (a, b) in enumerate(zip(before, after)) if a != b]
    require((delta == []) == (field["class"] in ("code", "callees")), "helper verdict")
    return dict(offset=field["offset"], endpoint=hex(at), compiled_size=len(code), target_size=n,
                different_bytes_outside_fields=delta)


def methods(node, field, edge):
    table = int(field["to"], 16)
    require([p["position"] for p in edge["writer"]] == [0, 24, 32, 40], "method count")
    linked = dict(edge["pointers"])
    output = []
    for item in edge["writer"]:
        p = item["position"]
        ref = item["compiled"]
        raw = code_check(ref, item["linked"])
        pc = node.node.pointer[table+p]
        n = node.elf.fdes[pc]["end"] - pc
        expected = node.elf.body(pc, n)
        require(linked[p] == item["to"] and n == len(raw) and
                sha(mask(expected, ref["fields"])) == ref["sha256"], "method mismatch")
        row = dict(position=p, target=hex(pc), size=n)
        if item.get("reserve"):
            call, = item["reserve"]
            ptr = call["offset"]
            reserve = code_check(call["compiled"], call["linked"])
            require(ptr in ref["fields"] and raw[ptr-1] == 0xe8, "reserve site")
            linked_pc = int(item["to"], 16)
            require(linked_pc+ptr+4+struct.unpack_from("<i", raw, ptr)[0] ==
                    int(call["to"], 16), "linked reserve")
            to = pc+ptr+4+struct.unpack_from("<i", expected, ptr)[0]
            target_n = node.elf.fdes[to]["end"]-to
            match = len(reserve) == target_n and sha(mask(
                node.elf.body(to, target_n), call["compiled"]["fields"])) == call["compiled"]["sha256"]
            row.update(reserve=hex(to), compiled_size=len(reserve), target_size=target_n,
                       masked_reserve_equal=match)
        output.append(row)
    verified = [x["masked_reserve_equal"] for x in output if "reserve" in x]
    require(len(verified) == 2 and all(verified) == (field["class"] == "data"),
            "vtable verdict contradicts the two reserve helpers")
    return output


def linked_field(start, live, f, edge):
    p = f["offset"]
    operand = live[p:p+4]
    require((edge["offset"], edge["kind"], edge["addend"]) ==
            (p, f["kind"], f["delta"] - 4), "object field")
    slot = start+p+4+struct.unpack("<i", operand)[0]-f["delta"]
    require(edge["slot"] == hex(slot) and edge["operand"] == operand.hex(), "linked operand")
    ref = f["compiled"]
    if "function" in ref:
        require(edge["symbol"] == ref["function"] and edge["referent"] == ref["sha256"] and
                edge["bytes"] == ref["size"], "function identity")
    if "undefined" in ref:
        require(edge["symbol"] == ref["undefined"], "external symbol")
    if "location" in ref:
        require(edge["location"] == ref["location"], "panic coordinate")
    if "data" in ref:
        positions = ref["pointers"]
        require(mask(bytes.fromhex(edge["data"]), positions, 8) ==
                mask(bytes.fromhex(ref["data"]), positions, 8) and
                [p for p, _ in edge["pointers"]] == positions, "constant identity")
    if "cell" in ref:
        require(edge["cell"] == ref["cell"] and edge["section"] == ".data", "writable symbol")


def inspect(node, row, capture, damage):
    start = int(row["start"], 16)
    old, offset, size, expected = PLACED[start]
    prior = (ROOT / "research/work-items" / old / "placed.bin").read_bytes()[offset:offset+size]
    require(sha(prior) == expected, "earlier placement digest")
    require(capture["start"] == row["start"] and refs.plain(capture["symbol"]) == row["symbol"]
            and size == row["bytes"] == capture["size"], "caller identity")
    fields = row["fields"]
    raw, live = (bytes.fromhex(capture[k]) for k in ("object", "linked"))
    offsets = [f["offset"] for f in fields]
    require(len(capture["fields"]) == len(fields) and len(raw) == len(live) == size and
            sha(raw) == row["sha256"] and raw == mask(live, offsets) == mask(prior, offsets),
            "caller and masks")
    actual = node.elf.body(start, size)
    placed = compare(prior, actual, [])
    require(placed["raw_equal"], "previous placement differs")
    before = compare(raw, actual, capture["fields"])
    require(before["relocation_qualified"], "object mismatch")
    target_frame = frame(node.elf.frame(start))
    require(capture["frame"]["range"] == target_frame["range"] == size and
            capture["frame"]["sites"] == target_frame["sites"], "landing pads")
    require(uc.cause(unframe(capture["frame"]), node.elf.frame(start)) == capture["node_frame"],
            "frame classification")
    verify.check(node, row)
    info = dict(start=hex(start), unlinked=before, previous=placed,
                linked_equal=sum(a == b for a, b in zip(live, actual)), helpers=[],
                frame=capture["node_frame"], bindings=[])
    for ix, (f, edge) in enumerate(zip(fields, capture["fields"])):
        p = f["offset"]
        linked_field(int(capture["source"], 16), live, f, edge)
        slot = decode(node, start, prior, f)
        info["bindings"].append([p, slot, f["to"], f["class"]])
        if "callee" in edge:
            info["helpers"].append(child(node, f, edge))
        if "writer" in edge:
            info["writer"] = methods(node, f, edge)
        if damage:
            for change in ("omit", "class", "destination"):
                corrupted = deepcopy(row)
                c = corrupted["fields"][ix]
                if change == "omit":
                    corrupted["fields"].pop(ix)
                elif change == "class":
                    c["class"] = "other" if f["class"] == "code" else "code"
                else:
                    c["to"] = "wrong"
                refuse(lambda: verify.check(node, corrupted))
            wrong = bytearray(live)
            wrong[p] ^= 1
            refuse(lambda: linked_field(int(capture["source"], 16), wrong, f, edge))
    return info



def baseline(rows):
    return {int(r["start"], 16): r for r in rows if int(r["start"], 16) in PLACED}


def path_ids():
    sources = [OLD.parent / 'RE-009-i3910-storage-integration/baseline' / "records.json", MARKER / "linked.py"]
    sources.extend(Path(m.__file__) for m in (refs, verify, refs.deep, refs.placer, uc,
                                              refs.raw_equal, refs.raw_equal.closure, refs.rules))
    for name in (*PCS, "db-hub-ownership"):
        root = ROOT / "research/work-items" / ("RE-009-node115-" + name)
        sources.extend(p for p in root.rglob("*") if p.suffix in (".rs", ".sh", ".toml", ".lock"))
    # record.log binds the historical name and digest. Read its frozen
    # content even after the live review grew from 97 to 126 profiles.
    return {str((OLD / "records.json" if file == sources[0] else file).resolve().relative_to(ROOT.resolve())): sha(file.read_bytes())
            for file in sources}


def validate(data):
    node = refs.Target()
    require(sha(node.elf.data) == SHA and sha((OLD.parent / 'RE-009-i3910-storage-integration/baseline' / "records.json").read_bytes()) == HISTORY,
            "unexpected target or original records")
    old = json.loads((OLD.parent / 'RE-009-i3910-storage-integration/baseline' / "records.json").read_bytes())
    history = baseline(old)
    outcomes, records = {}, {}
    for case in CASES:
        rows, findings = [], []
        require([g["build"] for g in data[case]] == sorted(PCS), "three separate links")
        for group in data[case]:
            expected = PCS[group["build"]]
            require([int(r["start"], 16) for r in group["rows"]] == expected and
                    len(group["definitions"]) == len(expected), "link scope")
            for row, obj in zip(group["rows"], group["definitions"]):
                findings.append(inspect(node, row, obj, case == "selected"))
                rows.append(row)
        records[case] = baseline(rows)
        outcomes[case] = findings
        print(case, verify.summary(rows))
    changes, missing = [], []
    for va in PLACED:
        original, new, shifted = (records[k][va] for k in CASES)
        prior = history[va]
        for record in (original, new, shifted):
            require((record["sha256"], record["bytes"]) == (prior["sha256"], prior["bytes"]),
                    "changed caller code")
            require(len(record["fields"]) == len(prior["fields"]), "changed field count")
        for h, a, b, c in zip(*(r["fields"] for r in (prior, original, new, shifted))):
            for attr in ("offset", "kind", "delta", "to"):
                require(h[attr] == a[attr] == b[attr] == c[attr], "identity of historical edge")
            require(a["class"] == h["class"], "baseline rebuild")
            if h["class"] in refs.SAME + ("cell",):
                require(h["class"] == b["class"], "regressed existing match")
            if h["class"] == "position":
                loc = b["compiled"]["location"]
                require(c["class"] == "position" and b["class"] == "location" and
                        c["compiled"]["location"] == [loc[0], loc[1]+1, loc[2]], "line shift")
            else:
                require(b == c, "shift changed unrelated reference")
            if h["class"] != b["class"]:
                changes.append([hex(va), h["offset"], b["to"], h["class"], b["class"]])
                reject = deepcopy(original)
                next(f for f in reject["fields"] if f["offset"] == h["offset"])["class"] = b["class"]
                refuse(lambda: verify.check(node, reject))
            if b["class"] not in refs.SAME + ("cell",):
                missing.append([hex(va), b["offset"], b["to"]])
    require(Counter((a[3], a[4]) for a in changes) ==
            {("position", "location"): 5, ("other", "code"): 4}, "improvement counts")
    require(len(missing) == 5, "remaining mismatches")
    rows = [records["selected"][va] for va in sorted(PLACED)]
    # The old checker trusts the earlier callee and pointer searches.
    # Demonstrate the ambiguous relabels against it before applying our checks.
    ambiguous = []
    for row in rows:
        for ix, field in enumerate(row["fields"]):
            original_class = field["class"]
            if original_class == "code":
                changed = "callees"
            elif field["compiled"].get("pointers"):
                changed = "data" if original_class == "other" else "other"
            else:
                continue
            altered = deepcopy(row)
            altered["fields"][ix]["class"] = changed
            verify.check(node, altered)
            ambiguous.append([row["start"], field["offset"], original_class, changed])
            if changed == "data":
                # The bytes in the vtable alone would allow an incorrect promotion.
                obj, = [obj for group in data["selected"] for obj in group["definitions"]
                        if obj["start"] == row["start"]]
                refuse(lambda: inspect(node, altered, obj, False))
    require(Counter(tuple(a[2:]) for a in ambiguous) == {
        ("code", "callees"): 69, ("data", "other"): 13, ("other", "data"): 1,
    }, "pointer and function classification boundary")
    print("Legacy checker accepted 82 downgrades and one false vtable promotion")
    print("Two linked reserve helpers refuted the false promotion")
    merged = [records["selected"].get(int(r["start"], 16), r) for r in old]
    for audit in (old, merged):
        require(len(audit) == 97 and verify.controls(node, audit) == 11, "audit damage controls")
        for row in audit:
            verify.check(node, row)
        print("Full audit with 11 controls", verify.summary(audit))
    print("Rejected 163 linked operand changes, 489 record edits and", len(changes), "relabels")
    print("Accepted", len(changes), "improvements. Remaining differences", missing)
    return rows, dict(target_sha256=SHA, changed=changes, remaining=missing, results=outcomes,
                      pinned_inputs=path_ids(), legacy_ambiguous=ambiguous)


def as_json(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"))+"\n").encode()


def archived(name, log, comparison_log):
    data = json.loads(gzip.decompress((HERE / name).read_bytes()))
    lines = (HERE / log).read_text(encoding="utf-8").splitlines()
    for case in CASES:
        for entry in data[case]:
            raw = (json.dumps([entry], sort_keys=True, indent=2)+"\n").encode()
            expected = f"{sha(raw)} {case}-{entry['build']}.json"
            require(lines.count(expected) == 1, "capture missing from " + log)
    rows, result = validate(data)
    verdict = (HERE / comparison_log).read_text(encoding="utf-8").splitlines()
    for path, value in (("records.json", rows), ("comparison.json", result)):
        raw = (json.dumps(value, sort_keys=True, indent=2)+"\n").encode()
        require(f"{sha(raw)} {path}" in verdict, f"{path} from {comparison_log}")
    return data, rows, result


def run(fresh=None, write=False, archives=False):
    archive = HERE / "captures.json.gz"
    if archives:
        require(not write and fresh is None, "--archives is a separate static check")
        data, rows, result = archived("captures.json.gz", "build.log", "record.log")
    else:
        if write:
            require(fresh is not None, "--write needs fresh builds")
            data = load(fresh)
        else:
            data = json.loads(gzip.decompress(archive.read_bytes()))
        rows, result = validate(data)
        if write:
            archive.write_bytes(gzip.compress(as_json(data), compresslevel=9, mtime=0))
    if archives or (fresh is not None and not write):
        if archives:
            new, new_rows, new_result = archived("initial.json.gz", "initial.log", "build.log")
        else:
            new = load(fresh)
            new_rows, new_result = validate(new)
        require(rows == new_rows, "fresh selected rows differ")
        # Actual linked addresses, operand bytes and whole ELFs may vary by path.
        for mode in CASES:
            for prev, now in zip(data[mode], new[mode]):
                require(prev["rows"] == now["rows"], "fresh field census")
                for a, b in zip(prev["definitions"], now["definitions"]):
                    for k in ("object", "frame", "node_frame", "start"):
                        require(a[k] == b[k], f"fresh {k} differs")
            for a, b in zip(result["results"][mode], new_result["results"][mode]):
                for k in ("start", "unlinked", "bindings", "helpers", "writer"):
                    require(a.get(k) == b.get(k), f"fresh {k} differs")
        if archives:
            print("18 capture hashes, both comparisons, compiler bytes, unwind and fields agree")
        else:
            print("Fresh compiler bytes, unwind and reference classifications agree")
    for name, value in (("records.json", rows), ("comparison.json", result)):
        raw = (json.dumps(value, sort_keys=True, indent=2)+"\n").encode()
        path = HERE / name
        if write:
            path.write_bytes(raw)
        require(path.read_bytes() == raw, name)
        print(sha(raw), name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--fresh", type=Path, help="compare nine fresh link captures")
    parser.add_argument("--write", action="store_true", help="save evidence from --fresh")
    parser.add_argument("--archives", action="store_true", help="also replay the first nine link captures")
    args = parser.parse_args()
    run(args.fresh, args.write, args.archives)

