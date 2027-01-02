"""Recover the second entry into blocking from seven node #115 work paths."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image
from byte_progress import compare

PREVIOUS = HERE.parent / "RE-001-node115-blocking-references"
OLD = runpy.run_path(str(PREVIOUS / "rebuild.py"))
BLOCK = OLD["P"]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FAMILIES = {629: "slice", 639: "direct", 686: "extra"}
# Use unrelated FDEs from the previous survey, never the capture functions
# that supplied the earlier conditional dispatch evidence.
ROLES = """site tls std_location access_error display format panic_fmt destroy register
accessor scoped reset_location reset_message runtime_location runtime_message
access_location runtime_drop cleanup worker_drop unwind""".split()
ANCHORS = [
    ((0x2700cc0, 0x2701050), 901,
     (52, 96, 148, 155, 408, 420, 439, 504, 516, 607, 717, 727, 739, 748, 760, 775, 795, 803, 881, 845)),
    ((0x4e44fd0, 0x4e46b50), 748,
     (46, 94, 146, 153, 339, 351, 370, 376, 386, 522, 628, 638, 650, 659, 671, 686, 706, 714, 728, 737)),
]


def sha(data):
    return sha256(data).hexdigest()


def body(im, a):
    return BLOCK["read"](im, a, im.exact_fde(a)[1]-a)


def references(im, a):
    raw = body(im, a)
    return {pc-a: (k, dest) for pc, k, dest in OLD["refs"](raw, a)}


def anchors(im):
    # The independent caller at 0x3915d30 supplies both GOT operands.
    outside = references(im, 0x3915d30)
    fixed = {"save": outside[39], "release": outside[221]}
    if not (fixed == {"save": (9, 0x64e61d0), "release": (9, 0x64df4a0)}):
        raise AssertionError()
    if not ([im.relative()[v] for _, v in fixed.values()] == [0x38c2e00, 0x635de30]):
        raise AssertionError()
    hashes = {hex(0x3915d30): sha(body(im, 0x3915d30))}
    groups = []
    for pair, length, offsets in ANCHORS:
        table = dict(fixed)
        for a in pair:
            raw = body(im, a)
            if not (len(raw) == length):
                raise AssertionError()
            hashes[hex(a)] = sha(raw)
            sites = references(im, a)
            for role, pc in zip(ROLES, offsets, strict=True):
                if not (table.setdefault(role, sites[pc]) == sites[pc]):
                    raise AssertionError()
            if length == 901:
                if not (sites[354] == table["release"]):
                    raise AssertionError()
        if not (table["tls"] == (22, -0x1130)):
            raise AssertionError()
        if not (im.location(table["site"][1], im.relative()) == ("base/src/u.rs", 531, 9)):
            raise AssertionError()
        groups.append(table)
    return groups, hashes


def captures(im):
    doc = json.loads((PREVIOUS / "comparison.json").read_bytes())
    if not (doc["target_sha256"] == TARGET):
        raise AssertionError()
    survey = {r["start"]: r for r in doc["survey"]}
    parents = {}
    for r in doc["records"]:
        a = r["start"]
        code = body(im, a)
        if not (sha(code) == r["target_body_sha256"]):
            raise AssertionError()
        destinations = []
        for field in r["plan"]:
            if field["role"] == "work":
                p = field["offset"]
                dest = a+p+4+struct.unpack_from("<i", code, p)[0]
                if not (code[p-1] == 0xe8 and dest == field["observed"]):
                    raise AssertionError()
                destinations.append(dest)
        first, second = destinations
        if not (first == second):
            raise AssertionError()
        if first in survey:
            if not (first not in parents and len(body(im, first)) in FAMILIES):
                raise AssertionError()
            parents[first] = a
    if not (len(parents) == 7):
        raise AssertionError()
    if not (set(parents).isdisjoint({a for pair, _, _ in ANCHORS for a in pair} | {0x3915d30})):
        raise AssertionError()
    return parents


def compiler(directory):
    functions, _ = BLOCK["sources"](directory)
    methods = {}
    for n, family in FAMILIES.items():
        (name, obj, sec), = [row for row in functions if f"outer_{family}17h" in row[0]
                             and row[0].startswith("_ZN8blocking")]
        raw = obj.data[sec]
        if not (len(raw) == n):
            raise AssertionError()
        roles = ["save"] + OLD["sequence"](n == 686)
        roles.insert(-2, "release")
        plan = []
        for role, (pos, kind, add, (label, _, _)) in zip(roles, obj.operands(sec), strict=True):
            if not (add == -4 and raw[pos:pos+4] == bytes(4)):
                raise AssertionError()
            marker = {"save": "4save4save", "scheduler": "14with_scheduler", "work": f"write_{family}",
                      "release": "_rjem_sdallocx", "unwind": "_Unwind_Resume",
                      "display": "fmt..Display", "tls": "7context7CONTEXT",
                      "register": "10linux_like8register", "destroy": "eager7destroy",
                      "accessor": "FnOnce9call_once", "scoped": "Scoped", "panic_fmt": "panic_fmt",
                      "runtime_drop": "exit_runtime..Reset", "worker_drop": "block_in_place..Reset",
                      "access_error": "panic_access_error", "cleanup": "panic_in_cleanup"}.get(role)
            if marker:
                if not (marker in label):
                    raise AssertionError()
            else:
                if not (kind == 2):
                    raise AssertionError()
            mask = dict(offset=pos, kind=kind, addend=add)
            if kind == 22:
                mask["relaxation"] = "gottpoff-ie-le"
            plan.append(dict(role=role, mask=mask))
        methods[n] = raw, plan
    return methods


def link(raw, a, fields, group):
    code = bytearray(raw)
    pending = []
    for f in fields:
        m = f["mask"]
        p, k = m["offset"], m["kind"]
        if f["role"] in ("work", "scheduler"):
            if not (k == 4):
                raise AssertionError()
            pending.append(m)
            continue
        kind, dest = group[f["role"]]
        if not (kind == k):
            raise AssertionError()
        if k == 22:
            rex, op, mod = code[p-3:p]
            if not (rex in (0x48, 0x4c) and op == 0x8b and mod & 0xc7 == 5):
                raise AssertionError()
            code[p-3:p] = bytes((0x49 if rex == 0x4c else 0x48, 0xc7, 0xc0 | ((mod >> 3) & 7)))
        else:
            dest -= a+p+4
        struct.pack_into("<i", code, p, dest)
    if not (len(pending) == 3):
        raise AssertionError()
    return code, pending


def run(im, directory):
    groups, hashes = anchors(im)
    parents = captures(im)
    builds = {key: compiler(directory / key) for key in ("compact", "wide")}
    frozen = []
    for a, parent in sorted(parents.items()):
        n = im.exact_fde(a)[1]-a
        region = min(range(2), key=lambda j: min(abs(a-v) for v in ANCHORS[j][0]))
        if not (min(abs(a-v) for v in ANCHORS[region][0]) < 0x80000):
            raise AssertionError()
        for tag, functions in builds.items():
            raw, fields = functions[n]
            placed, pending = link(raw, a, fields, groups[region])
            swapped, _ = link(raw, a, fields, groups[1-region])
            frozen.append((a, parent, region, tag, raw, fields, placed, pending, swapped))
    records, rejected, blob, unlinked = [], [], bytearray(), bytearray()
    totals = Counter()
    for a, parent, region, tag, raw, fields, placed, pending, swapped in frozen:
        native = body(im, a)
        original = compare(raw, native, [f["mask"] for f in fields])
        result = compare(placed, native, pending)
        if not (result["relocation_qualified"] == original["relocation_qualified"]):
            raise AssertionError()
        if not result["relocation_qualified"]:
            offsets = {629: [36, 37], 639: [31, 32], 686: [38, 39]}[len(raw)]
            if not (original["non_relocation_difference_offsets"] == result["non_relocation_difference_offsets"] == offsets):
                raise AssertionError()
            rejected.append(dict(start=a, profile=tag, raw_hex=raw.hex(), linked_hex=placed.hex(),
                                 original=original, comparison=result))
            continue
        swap = compare(swapped, native, pending)
        if not (not swap["relocation_qualified"] and not result["raw_equal"]):
            raise AssertionError()
        checked = []
        for f in fields:
            m = f["mask"]
            pos = m["offset"]
            seen, = struct.unpack_from("<i", native, pos)
            if m["kind"] != 22:
                seen += a + pos + 4
            rec = dict(**f, observed=seen)
            if m in pending:
                rec["extent"] = im.exact_fde(seen)[1]-seen
            else:
                if not (groups[region][f["role"]][1] == seen):
                    raise AssertionError()
                changed = bytearray(placed)
                struct.pack_into("<i", changed, pos, struct.unpack_from("<i", placed, pos)[0]+8)
                control = compare(changed, native, pending)
                if not (not control["relocation_qualified"]):
                    raise AssertionError()
                rec["shifted_differences"] = control["non_relocation_difference_offsets"]
            checked.append(rec)
        calls = [f for f in checked if f["role"] == "work"]
        if not (len(calls) == 2 and calls[0]["observed"] == calls[1]["observed"]):
            raise AssertionError()
        records.append(dict(id=f"node115-fp-nested-blocking-{a:x}", start=a, end=a+len(raw),
                            family=FAMILIES[len(raw)], parent=parent, profile=tag, region=region,
                            unlinked_sha256=sha(raw), source_offset=len(blob), source_body_sha256=sha(placed),
                            target_body_sha256=sha(native), original=original, comparison=result,
                            swapped=swap, swapped_hex=swapped.hex(), plan=checked, relocations=pending))
        blob.extend(placed)
        unlinked.extend(raw)
        totals.update(bytes=len(raw), raw=original["raw_equal_bytes"], placed=result["raw_equal_bytes"],
                      resolved=len(fields)-len(pending), open=len(pending))
        print(hex(parent), "->", hex(a), tag, FAMILIES[len(raw)], result["raw_equal_bytes"], "/", len(raw))
    if not (len(records) == len(rejected) == len(parents)):
        raise AssertionError()
    if not ({r["start"] for r in records} == {r["start"] for r in rejected} == set(parents)):
        raise AssertionError()
    print(dict(totals))
    return dict(target_sha256=TARGET, records=records, rejected=rejected, totals=totals,
                groups=groups, witnesses=hashes), blob, unlinked


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    image = load_image()
    if not (sha(image.blob) == TARGET):
        raise AssertionError()
    report, blob, unlinked = run(image, args.directory)
    for file, data in [("comparison.json", (json.dumps(report, sort_keys=True, separators=(",", ":"))+"\n").encode()),
                       ("placed.bin", bytes(blob)), ("unlinked.bin", bytes(unlinked))]:
        print(sha(data), file)
        if args.output:
            args.output.mkdir(exist_ok=True, parents=True)
            (args.output / file).write_bytes(data)
        else:
            if not ((HERE / file).read_bytes() == data):
                raise AssertionError()
