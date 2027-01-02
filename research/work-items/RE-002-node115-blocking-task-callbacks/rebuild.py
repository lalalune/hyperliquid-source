"""RE-002, #3906. Recover task callbacks and the helpers reached through them."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image
from byte_progress import compare

HANDOFF = HERE.parent / "RE-001-node115-foundation-blocking-handoff"
OLD = runpy.run_path(str(HANDOFF / "verify.py"))
BASE = "c9e6853e1f4d739e53dfd95f1d4776eaed6bfe4439f5e33f3819f5a343469afd"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Byte sizes identify candidate compiler sections together with their symbols.
SPECS = {
    "schedule": (21, "task3raw8schedule17h"),
    "dealloc": (68, "task3raw7dealloc17h"),
    "abort": (128, "task3raw17drop_abort_handle17h"),
    "shutdown": (200, "task3raw8shutdown17h"),
    "join": (656, "task3raw21drop_join_handle_slow17h"),
    "poll": (1184, "task3raw4poll17h"),
    "cancel": (522, "harness11cancel_task17h"),
    "complete": (889, "8complete17h"),
    "guard": (255, "414drop_in_place"),
    "cell": (188, "368drop_in_place"),
    "handle": (43, "51drop_in_place$LT$tokio..runtime..handle..Handle"),
    "trailer": (111, "56drop_in_place$LT$tokio..runtime..task..core..Trailer"),
}
REWRITE = {"4c8b25": "49c7c4", "4c033d": "4d8dbf", "4c8b2d": "49c7c5", "4c8b3d": "49c7c7"}


def sha(data):
    return sha256(data).hexdigest()


def raw(im, a):
    _, end = im.exact_fde(a)
    return OLD["read"](im, a, end-a)


def pc(body, start, off):
    return start+off+4+struct.unpack_from("<i", body, off)[0]


def replay(im, directory):
    historical = (HANDOFF / "records.json").read_bytes()
    if not (sha(historical) == "0b3db139d0aa69f3068b0316b0e89a379ea2cc1aaeb01b419418faafd49cea36"):
        raise AssertionError()
    original = json.loads(historical)
    current, code = OLD["verify"](im, directory / "4", directory / "1")
    archived = (HANDOFF / "rebuilt.hex").read_bytes()
    if not (sha(archived) == "cea235651da176605a375f9fe9be7b67fc2bcd323e3e6a765e88e14b82364be9"):
        raise AssertionError()
    if not (bytes.fromhex(archived.decode()) == code and len(code) == 13160):
        raise AssertionError()

    def index(doc):
        rows = doc["records"]+doc["rechecked"]+doc["supplemental"]
        keyed = {r["start"]: r for r in rows}
        if not (len(rows) == len(keyed) == 26):
            raise AssertionError()
        return keyed

    live = json.loads(json.dumps(current))
    old, new = index(original), index(live)
    if not (live["callers"] == original["callers"] and live["target_sha256"] == TARGET):
        raise AssertionError()
    for a, r in new.items():
        prior = old[a]
        if "prior_id" not in prior and "prior_id" in r:
            if not (r.pop("prior_id").endswith(f"-{a:x}")):
                raise AssertionError()
        if not (r == prior):
            raise AssertionError((hex(a), [k for k in r if r[k] != prior.get(k)]))
    print("Rechecked", len(old), "compiler bodies", len(code), sha(code))
    return old, code


def extract(directory):
    functions, symbols = OLD["base"]["sources"](directory / "1")
    templates, objects = {}, {}
    for role, (size, marker) in SPECS.items():
        choices = [(n, b, s) for n, b, s in functions if marker in n and len(b.data[s]) == size]
        code, = {b.data[s] for _, b, s in choices}
        name, owner, section = choices[0]
        ops = list(owner.operands(section))
        fields = []
        for p, k, d, (n, _, _) in ops:
            if not (code[p:p+4] == bytes(4)):
                raise AssertionError()
            f = dict(offset=p, kind=k, addend=d, symbol=n.partition(".llvm.")[0])
            if k == 23:
                if not ("LOCAL_PANIC_COUNT" in n and d in (0, 8)):
                    raise AssertionError()
                _, sec, ptr, length = symbols[n]
                if not (sec.startswith(".tbss.") and (ptr, length) == (0, 16)):
                    raise AssertionError()
            else:
                if not (k in (2, 4, 9, 22) and d == -4):
                    raise AssertionError()
            if k == 22:
                if not ("7context7CONTEXT" in n):
                    raise AssertionError()
                f["relaxation"] = "gottpoff-ie-le"
            fields.append(f)
        templates[role] = dict(name=name, fields=fields, code=code.hex(), sha256=sha(code))
        objects[role] = owner, section, ops
    return templates, objects


def census(im, templates):
    groups, counts = {}, {}
    for role, t in templates.items():
        code = bytes.fromhex(t["code"])
        ordinary = set(range(len(code)))
        for f in t["fields"]:
            p = f["offset"]
            ordinary.difference_update(range(p-(3 if f["kind"] == 22 else 0), p+4))
        keep = sorted(ordinary)
        pool = [a for a, end in im.fde_ends.items() if end-a == len(code)]
        groups[role] = {}
        for a in sorted(pool):
            native = raw(im, a)
            if all(code[i] == native[i] for i in keep):
                if not (compare(code, native, t["fields"])["relocation_qualified"]):
                    raise AssertionError()
                groups[role][a] = native
        counts[role] = dict(extents=len(pool), ordinary=len(keep), matches=list(groups[role]))
    return groups, counts


def nearest(values, anchor):
    distances = sorted((abs(v-anchor), v) for v in values)
    if not (len(distances) == 1 or distances[0][0] < distances[1][0]):
        raise AssertionError()
    return distances[0][1]


def families(im, groups, registry):
    # The join callbacks, found by opcode comparison alone, select the tables.
    # Independent output and deallocation functions identify the stage and cell.
    rel = im.relative()
    result = []
    for join in groups["join"]:
        tables = sorted(t-32 for t, x in rel.items() if x == join)
        slots, = {tuple(rel[t+8*i] for i in range(7)) for t in tables}
        poll, schedule, dealloc, output, slow, abort, shutdown = slots
        if not (slow == join):
            raise AssertionError()
        for table in tables:
            if not (OLD["read"](im, table, 80) == bytes(56)+struct.pack("<3Q", 88, 32, 48)):
                raise AssertionError()
        body = raw(im, output)
        if not (len(body) == 355 and body[336] == 0xe8):
            raise AssertionError()
        if not (registry[output]["source"]["body_sha256"] == sha(body)):
            raise AssertionError()
        stage = pc(body, output, 337)
        if not (registry[stage]["source"]["body_sha256"] == sha(raw(im, stage))):
            raise AssertionError()
        if not (len(raw(im, stage)) == 185):
            raise AssertionError()
        cells = {}
        for x, off in ((dealloc, 8), (abort, 43), (shutdown, 115)):
            if not (raw(im, x)[off-1] == 0xe8):
                raise AssertionError()
            cells[x] = pc(raw(im, x), x, off)
        cell, = set(cells.values())
        trailer = nearest(groups["trailer"], cell)
        if not (registry[trailer]["source"]["body_sha256"] == sha(raw(im, trailer))):
            raise AssertionError()
        helpers = {}
        for role, pos in (("cancel", 113), ("guard", 113), ("complete", 341)):
            helpers[role], = (a for a, b in groups[role].items() if pc(b, a, pos) == stage)
        if not (pc(raw(im, shutdown), shutdown, 92) == helpers["cancel"]):
            raise AssertionError()
        if not (pc(raw(im, shutdown), shutdown, 107) == helpers["complete"]):
            raise AssertionError()
        row = dict(tables=tables, slots=slots, cell_witnesses=cells, cell=cell, stage=stage,
                   trailer=trailer, poll=poll, join=join, output=output, dealloc=dealloc,
                   abort=abort, shutdown=shutdown, schedule=schedule, **helpers)
        for role in ("cancel", "complete", "guard", "cell", "join", "schedule", "abort", "dealloc", "shutdown"):
            if not (row[role] in groups[role]):
                raise AssertionError()
        result.append(row)
    if not ([len(r["tables"]) for r in result] == [14, 1, 36]):
        raise AssertionError()
    if not ([len(raw(im, r["poll"])) for r in result] == [1184, 1364, 1184]):
        raise AssertionError()
    return result


def poll_data(im, family, obj):
    # Resolve all four PC32 switch entries against the start of this poll.
    # This search never reads the poll's own address operand.
    b, s, ops = obj
    by_off = {p: arg[1] for p, _, _, arg in ops}
    poll = family["poll"]
    cases = []
    for i, (off, kind, addend, (_, sec, value)) in enumerate(b.operands(by_off[106])):
        if not ((off, kind, sec, value) == (i*4, 2, s, 0)):
            raise AssertionError()
        if not (0 <= addend-off < len(b.data[s])):
            raise AssertionError()
        cases.append(addend-off)
    if not (len(cases) == 4):
        raise AssertionError()
    ro = im.named[".rodata"]
    literal_bytes = OLD["read"](im, ro["address"], ro["size"])
    jump, = (ro["address"]+4*i for i, x in enumerate(memoryview(literal_bytes).cast("i"))
             if x+ro["address"]+4*i == poll+cases[0] and
             all(d+ro["address"]+4*i == poll+c for d, c in
                 zip(struct.unpack_from("<4i", literal_bytes, 4*i), cases, strict=True)))
    result = {106: jump}
    alternatives = {}
    for p in (297, 469):
        literal = b.data[by_off[p]]
        options = [ro["address"]+hit.start() for hit in re.finditer(re.escape(literal), literal_bytes)]
        alternatives[p] = options
        result[p] = nearest(options, jump)
        loc = by_off[p+7]
        _, length, line, col = struct.unpack("<QQII", b.data[loc])
        (off, kind, addend, (_, path, ptr)), = b.operands(loc)
        if not ((off, kind) == (0, 1)):
            raise AssertionError()
        name = b.data[path][ptr+addend:ptr+addend+length].decode()
        if not ("/tokio-1.53.1/src/" in name):
            raise AssertionError()
        suffix = "/src/"+name.split("/tokio-1.53.1/src/")[1]
        region = im.named[".data.rel.ro"]
        data = OLD["read"](im, region["address"], region["size"])
        candidates = []
        for hit in re.finditer(re.escape(struct.pack("<II", line, col)), data):
            t = region["address"]+hit.start()-16
            if t in im.relative() and im.location(t, im.relative())[0].endswith(suffix):
                candidates.append(t)
        alternatives[p+7] = candidates
        result[p+7] = nearest(candidates, min(family["tables"]))
    if not (len(alternatives[297]) == len(alternatives[304]) == 7):
        raise AssertionError()
    if not (len(alternatives[469]) == len(alternatives[476]) == 5):
        raise AssertionError()
    return dict(addresses=result, alternatives=alternatives, cases=cases)


def predictions(im, a, role, template, groups, family):
    direct = {
        "poll": {194: "cancel", 207: "cell", 540: "stage", 686: "stage", 753: "complete",
                 820: "stage", 1102: "guard"},
        "cancel": {113: "stage", 274: "stage", 365: "stage", 380: "stage"},
        "join": {200: "stage", 355: "cell", 407: "stage"},
        "guard": {113: "stage", 202: "stage"},
        "complete": {341: "stage", 448: "cell", 636: "stage"},
        "cell": {37: "stage", 108: "stage", 170: "trailer"},
        "dealloc": {8: "cell"}, "abort": {43: "cell"},
        "shutdown": {92: "cancel", 107: "complete", 115: "cell"},
    }.get(role, {})
    links = []
    for field in template["fields"]:
        p, k = field["offset"], field["kind"]
        if k == 22:
            via = "builder"
            t = struct.unpack_from("<i", raw(im, 0x5cf9600), 3344)[0]
            if not (t == -0x1130):
                raise AssertionError()
        elif k == 23:
            via = "panic"
            t = struct.unpack_from("<i", raw(im, 0x5c9f140), 5)[0]+field["addend"]
            if not (t == -0x460+field["addend"]):
                raise AssertionError()
        elif p in direct:
            if not (k == 4):
                raise AssertionError()
            via = direct[p]
            if via == "cell":
                # The other two out of three slot methods suffice if measuring
                # one of the methods used to establish the family.
                t, = {v for x, v in family["cell_witnesses"].items() if x != a}
            else:
                t = family[via]
        elif role == "poll" and p in family["data"]["addresses"]:
            if not (k == 2):
                raise AssertionError()
            via, t = "data", family["data"]["addresses"][p]
        else:
            via = "peers"
            peers = groups[role]
            t, = {pc(code, x, p) for x, code in peers.items() if x != a}
        links.append(dict(via=via, destination=t))
    return links


def place(code, a, fields, plan, shift=None):
    placed = bytearray(code)
    for f, e in zip(fields, plan, strict=True):
        off, k = f["offset"], f["kind"]
        value = e["destination"]+(8 if off == shift else 0)
        if k == 22:
            placed[off-3:off] = bytes.fromhex(REWRITE[code[off-3:off].hex()])
        elif k != 23:
            value -= a+off+4
        if not (placed[off:off+4] == bytes(4)):
            raise AssertionError()
        struct.pack_into("<i", placed, off, value)
    return bytes(placed)


def build(im, directory, reg):
    history, archive = replay(im, directory)
    templates, objects = extract(directory)
    groups, counts = census(im, templates)
    fams = families(im, groups, reg)
    selection = {}
    for index, family in enumerate(fams):
        poll = family["poll"]
        if poll in groups["poll"]:
            family["data"] = poll_data(im, family, objects["poll"])
            selection[poll] = ("poll", index)
        else:
            if not (poll == 0x3d17070):
                raise AssertionError()
        # Check the reverse association as well. Each guard has an
        # incoming direct call in its own poll. The 1364-byte poll is
        # used solely as a witness for the corresponding guard.
        off = 1102 if len(raw(im, poll)) == 1184 else 1288
        if not (raw(im, poll)[off-1] == 0xe8 and pc(raw(im, poll), poll, off) == family["guard"]):
            raise AssertionError()
        for role in ("join", "cell", "cancel", "complete", "guard", "dealloc", "abort", "shutdown"):
            a = family[role]
            if a not in reg or reg[a]["source"]["body_sha256"] != sha(raw(im, a)):
                if not (a not in selection):
                    raise AssertionError()
                selection[a] = (role, index)
    for role in ("handle", "schedule"):
        for a in groups[role]:
            if a not in reg or reg[a]["source"]["body_sha256"] != sha(raw(im, a)):
                if not (a not in selection):
                    raise AssertionError()
                selection[a] = (role, None)
    rows, saved, blob = [], [], bytearray()
    ctr = Counter()
    for a, (role, i) in sorted(selection.items()):
        t = templates[role]
        target = groups[role][a]
        code = bytes.fromhex(t["code"])
        if a in history:
            h = history[a]
            if not (sha(code) == h["source_body_sha256"]):
                raise AssertionError()
            if not (code == archive[h["source_offset"]:h["source_offset"]+len(code)]):
                raise AssertionError()
        old = reg.get(a)
        if old:
            if not (old.get("dependency") in ("rust-core", "vendored-crates")):
                raise AssertionError()
            if not (sha(target) == old["target_body_sha256"] and sha(code) == old["source"]["body_sha256"]):
                raise AssertionError()
            saved.append(old)
        fields = t["fields"]
        plan = predictions(im, a, role, t, groups, fams[i] if i is not None else None)
        placed = place(code, a, fields, plan)
        before = compare(code, target, fields)
        if not (placed == target):
            raise AssertionError((role, hex(a), compare(placed, target, [])["raw_difference_offsets"]))
        for f, e in zip(fields, plan, strict=True):
            p = f["offset"]
            shifted = place(code, a, fields, plan, p)
            e["shifted_errors"] = compare(shifted, target, [])["raw_difference_offsets"]
            if not (e["shifted_errors"] and all(p <= q < p+4 for q in e["shifted_errors"])):
                raise AssertionError()
            ctr[f["kind"]] += 1
        name = old["id"] if old else f"node115-blocking-task-{role}-{a:x}"
        rows.append(dict(start=a, end=a+len(code), id=name, role=role, family=i,
                         source_offset=len(blob), source_body_sha256=sha(placed),
                         target_body_sha256=sha(target), original=before, links=plan,
                         prior_index=len(saved)-1 if old else None))
        blob.extend(placed)
    totals = dict(windows=len(rows), new=len(rows)-len(saved), size=len(blob),
                  new_bytes=sum(r["end"]-r["start"] for r in rows if r["prior_index"] is None),
                  before=sum(r["original"]["raw_equal_bytes"] for r in rows),
                  fields=sum(ctr.values()), kinds=dict(ctr), roles=dict(Counter(r["role"] for r in rows)))
    print("node115", TARGET)
    print("placements", totals)
    print("placed", sha(blob))
    return dict(target_sha256=TARGET, base_sha256=BASE, templates=templates, census=counts, families=fams,
                records=rows, totals=totals, placed_sha256=sha(blob)), blob, saved


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("directory", "registry", "out"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    if not (sha(args.registry.read_bytes()) == BASE):
        raise AssertionError()
    db = json.loads(args.registry.read_bytes())
    if not (db["targets"]["node115"]["sha256"] == TARGET):
        raise AssertionError()
    im = load_image()
    if not (sha(im.blob) == TARGET):
        raise AssertionError()
    report, blob, saved = build(im, args.directory, {w["start"]: w for w in db["windows"] if w["target"] == "node115"})
    args.out.mkdir(exist_ok=False)
    (args.out / "placed.bin").write_bytes(blob)
    for name, obj in (("comparison", report), ("previous", saved)):
        (args.out / (name+".json")).write_text(json.dumps(obj, sort_keys=True, separators=(",", ":"))+"\n")
