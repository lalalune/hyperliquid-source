"""Resolve #115 L1Map entry references independently of the winning call pairs."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare

PAIRS = HERE.parent / "RE-001-node115-l1map-pairs"
BASE = "7f428a7edbda5d8fe3f940cf3f64d025338df61ff36ea4a7a51479a14f04eb57"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def sha(data):
    return sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def prepare(p, build, image, frames, groups, old):
    obj, roots, bodies = p["source_index"](build)
    census = p["census"]()
    excluded = {r["start"] for r in census}
    if not (len(excluded) == 107 and len(bodies) == 118):
        raise AssertionError()
    if not (excluded.isdisjoint(g["start"] for g in groups)):
        raise AssertionError()
    by_size = defaultdict(list)
    for a, end in frames.items():
        if a not in excluded:
            by_size[end["end"] - a].append(a)
    cache = {}

    def possible(label, near):
        if (label, near) not in cache:
            (owner, sym), = bodies[label]
            raw = owner.symbol_bytes(sym)
            fields = p["helper_fields"](owner, sym)
            options = []
            for a in by_size[len(raw)]:
                if abs(a - near) <= p["RADIUS"]:
                    native = p["read_va"](image, a, len(raw))
                    if compare(raw, native, fields)["relocation_qualified"]:
                        options.append(a)
            cache[label, near] = sorted(options)
        return cache[label, near]

    plans = []
    for q in census:
        start = q["start"]
        w = old[q["id"]]
        if not (frames[start]["end"] == w["end"] == q["end"] and w["start"] == start):
            raise AssertionError()
        if not (w["component"] == "foundation" and w["target"] == "node115" and "dependency" not in w):
            raise AssertionError()
        if w["relocations"] is None:
            if not (w["source"]["path"] == str(PAIRS.relative_to(ROOT) / "linked-code.bin")):
                raise AssertionError()
            continue
        group = min(groups, key=lambda g: abs(start - g["start"]))
        if not (abs(start - group["start"]) < p["RADIUS"]):
            raise AssertionError()
        aliases, plan = [], None
        for sym in roots[q["source"]]:
            if q["role"] + "17h" not in sym[0]:
                continue
            raw = obj.symbol_bytes(sym)
            fields = p["plans"](obj, sym, group)
            if not ([f["kind"] for f in fields] == [4, 4, 2, 2, 9]):
                raise AssertionError()
            aliases.append([possible(f.pop("symbol"), group[f["role"]]) for f in fields[:2]])
            if not (plan is None or fields == plan):
                raise AssertionError()
            plan = fields
        if not (plan and sha(raw) == q["source"] == w["source"]["body_sha256"]):
            raise AssertionError()
        # Include aliases whose other call has no candidate, even on a rejected root.
        for j, f in enumerate(plan[:2]):
            choices = sorted({a for pair in aliases for a in pair[j]})
            f["choices"] = choices
            if len(choices) == 1:
                f["destination"], = choices
        plans.append((q, w, raw, group["start"], sorted(aliases), plan))
    if not (len(plans) == 101):
        raise AssertionError()
    return plans


def evaluate(p, image, plans, pairs):
    saved = {r["id"]: r for r in pairs["entries"] + pairs["rejected"]}
    records, previous, blob = [], [], bytearray()
    totals, roles, documents = Counter(), Counter(), {}
    for q, w, raw, anchor, aliases, plan in plans:
        a = q["start"]
        if not (aliases == sorted(t["choices"] for t in saved[q["id"]]["attempts"])):
            raise AssertionError()
        native = p["read_va"](image, a, len(raw))
        if not (sha(native) == q["target"] == w["target_body_sha256"]):
            raise AssertionError()
        spec = w["relocations"]
        path = ROOT / spec["path"]
        if path not in documents:
            documents[path] = read(path)
        mask = documents[path]
        for key in spec["pointer"]:
            mask = mask[key]
        before = compare(raw, native, mask)
        if not (before["relocation_qualified"]):
            raise AssertionError()
        pending, unpredicted = [], []
        linked, trial = bytearray(raw), bytearray(raw)
        for f, m in zip(plan, mask, strict=True):
            pos, d = f["offset"], f.get("destination")
            if not (m == dict(offset=pos, kind=f["kind"], width=4, addend=-4)):
                raise AssertionError()
            if not (all(f[k] == v for k, v in m.items()) and raw[pos:pos+4] == bytes(4)):
                raise AssertionError()
            observed = a + pos + 4 + struct.unpack_from("<i", native, pos)[0]
            f["observed"] = observed
            if d is None:
                unpredicted.append(m)
            else:
                struct.pack_into("<i", trial, pos, d - a - pos - 4)
            if d != observed:
                if not (f["kind"] == 4):
                    raise AssertionError()
                pending.append(m)
                totals["wrong"] += int(d is not None)
                continue
            linked[pos:pos+4] = trial[pos:pos+4]
            roles[f["role"]] += 1
        after = compare(linked, native, pending)
        if not (pending and after["relocation_qualified"] and after["raw_equal_bytes"] > before["raw_equal_bytes"]):
            raise AssertionError()
        for f in plan:
            if f.get("destination") == f["observed"]:
                bad = bytearray(linked)
                pos = f["offset"]
                struct.pack_into("<i", bad, pos, f["destination"] + 8 - a - pos - 4)
                control = compare(bad, native, pending)
                if not (not control["relocation_qualified"]):
                    raise AssertionError()
                f["shifted_differences"] = control["non_relocation_difference_offsets"]
        rec = dict(id=w["id"], start=a, end=q["end"], role=q["role"], witness=anchor, aliases=aliases,
                   plan=plan, comparison=after, trial=compare(trial, native, unpredicted), trial_sha256=sha(trial),
                   prior_index=len(previous), unlinked_sha256=sha(raw), source_body_sha256=sha(linked),
                   source_offset=len(blob), target_body_sha256=sha(native), relocations=pending)
        if trial != linked:
            if not (not rec["trial"]["relocation_qualified"]):
                raise AssertionError()
            rec["rejected_hex"] = trial.hex()
            totals["rejected"] += 1
        records.append(rec)
        previous.append(w)
        blob.extend(linked)
        totals.update(before=before["raw_equal_bytes"], after=after["raw_equal_bytes"], bytes=len(raw),
                      placed=len(plan)-len(pending), remaining=len(pending))
    print(dict(totals), dict(roles))
    if not ((totals["placed"], totals["remaining"], totals["wrong"], totals["rejected"]) == (312, 193, 11, 10)):
        raise AssertionError()
    return dict(target_sha256=TARGET, base_sha256=BASE, totals=totals, roles=roles, records=records), previous, blob


def main():
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("registry", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    build = args.build.resolve()
    p = runpy.run_path(str(PAIRS / "rebuild.py"))
    # plans() authenticates the absolute source pathname emitted by the isolated build.
    p["plans"].__globals__["W5"] = build.parents[1] / p["W5"].relative_to(ROOT)
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if not (sha(image) == TARGET and sha(args.registry.read_bytes()) == BASE):
        raise AssertionError()
    old = {w["id"]: w for w in read(args.registry)["windows"]}
    frames = {f["start"]: f for f in p["PREV"]["fde_extents"](image)[1] if f["section"] == ".text"}
    groups = p["witnesses"](image, frames, p["PREV"]["relative_relocations"](image))
    plans = prepare(p, build, image, frames, groups, old)
    pairs = read(PAIRS / "linked-comparison.json")
    if not (groups == pairs["witnesses"]):
        raise AssertionError()
    p["NAME"]["verify_replay"](pairs, read(build / "linked-comparison.json"))
    for name in p["ARCHIVES"]:
        if not ((PAIRS / name).read_bytes() == (build / name).read_bytes()):
            raise AssertionError()
    doc, prev, blob = evaluate(p, image, plans, pairs)
    doc.update(witnesses=groups, radius=p["RADIUS"])
    for name, value in [("comparison.json", doc), ("previous.json", prev), ("placed.bin", blob)]:
        data = bytes(value) if value is blob else (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
        print(sha(data), name)
        if args.output:
            args.output.mkdir(exist_ok=True, parents=True)
            (args.output / name).write_bytes(data)
        else:
            if not (data == (HERE / name).read_bytes()):
                raise AssertionError()


if __name__ == "__main__":
    main()
