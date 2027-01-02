"""Predict the shared operands of eight #115 timed bucket dispatchers."""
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

PRIOR = HERE.parent / "RE-001-node115-foundation-bucket-run"
P = runpy.run_path(str(PRIOR / "verify.py"))
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "f37e9307c4cef69ea67a450c75d5da5bfd14c882134edf621fd0a9b09a807e59"
LOCAL = ("table", "once", "record_site", "lookup")


def sha(data):
    return sha256(data).hexdigest()


def rows(doc):
    result = {r["start"]: r for r in doc["records"] + doc["rechecked"]}
    if not (len(result) == 44):
        raise AssertionError()
    return result


def replay(im, build, original, registry):
    # Replay all the original controls. The old verifier partitions its output
    # by live registry membership. Check those IDs before comparing by address.
    live, code = P["verify"](im, build)
    if not (bytes.fromhex((PRIOR / "rebuilt.hex").read_text()) == code):
        raise AssertionError()
    if not (live["context"] == original["context"] and live["target_sha256"] == TARGET):
        raise AssertionError()
    current = json.loads((ROOT / "research/byte-windows.json").read_bytes())
    by_start = {w["start"]: w for w in current["windows"] if w["target"] == "node115"}
    fresh, old = rows(json.loads(json.dumps(live))), rows(original)
    if not (fresh.keys() == old.keys()):
        raise AssertionError()
    changes = []
    for a in sorted(old):
        r, s = dict(old[a]), fresh[a]
        if "prior_id" in s:
            if not (s["prior_id"] == by_start[a]["id"]):
                raise AssertionError()
        before = r.pop("prior_id", None)
        s.pop("prior_id", None)
        # Keep both IDs when a helper has been reclassified since the first build.
        if r["dependency"] and before != registry[a]["id"]:
            changes.append([a, "registry", before, registry[a]["id"]])
        if r["dependency"]:
            for index, (left, right) in enumerate([(r, s), *zip(r["bindings"], s["bindings"], strict=True)]):
                if left["symbol"] == right["symbol"]:
                    continue
                def stem(name):
                    name = re.sub(r"\.llvm\.\d+$", "", name)
                    return re.sub(r"17h[0-9a-f]{16}E$", "", name)
                if not (stem(left["symbol"]) == stem(right["symbol"])):
                    raise AssertionError()
                changes.append([a, index, left["symbol"], right["symbol"]])
                right["symbol"] = left["symbol"]
        if not (r == s):
            raise AssertionError(hex(a))
    print("Original code identical across", len(fresh), "FDEs and", len(code), "bytes")
    return changes


def regions(im, helpers):
    # All inputs here are separate functions or .rela.dyn slots.
    def starts(method):
        out = sorted(a for a, r in helpers.items() if r["method"] == method)
        if not (len(out) == 4):
            raise AssertionError()
        return out

    shims = starts("observer Once shim")
    callbacks = starts("observer Once callback")
    lookups = starts("observer lookup")
    rel = im.relative()
    data = im.named[".data.rel.ro"]
    tables, once, sites = [], [], []
    for slot, pointer in rel.items():
        if not data["address"] <= slot < data["address"] + data["size"] - 24:
            continue
        if pointer in shims and rel.get(slot + 8) in callbacks:
            table = slot - 24
            if not (P["read"](im, table, 24) == struct.pack("<3Q", 0, 8, 8)):
                raise AssertionError()
            tables.append(table)
        size, line, col = struct.unpack_from("<QII", im.blob, im.offset(slot) + 8)
        if 0 < size < 128 and (line, col) in ((219, 20), (118, 21)):
            loc = im.location(slot, rel)
            if loc == ("library/std/src/sync/once.rs", 219, 20):
                once.append(slot)
            if loc == ("base/src/bucket_guard.rs", 118, 21):
                sites.append(slot)
    if not (len(tables) == 5 and len(sites) == 4 and len(once) == 41):
        raise AssertionError()
    result = []
    for i, site in enumerate(sorted(sites)):
        table = nearest(site, tables)
        if not (rel[table+24] == shims[i] and rel[table+32] == callbacks[i]):
            raise AssertionError()
        result.append(dict(table=table, shim=shims[i], callback=callbacks[i],
                           once=nearest(table, once), record_site=nearest(table, sites), lookup=lookups[i]))
    if not (len({r["once"] for r in result}) == len({r["record_site"] for r in result}) == 4):
        raise AssertionError()
    return result, dict(tables=sorted(tables), sites=sorted(sites), once=sorted(once))


def nearest(x, choices):
    a, b = sorted(choices, key=lambda y: abs(x-y))[:2]
    if not (abs(x-a) < abs(x-b)):
        raise AssertionError()
    return a


def role(kind, name, owner, section, value):
    if kind == 9:
        return name
    if kind == 4:
        if name.startswith("_ZN5probe"):
            return "work"
        return "lookup" if "btree3map5entry" in name else name
    if not (kind == 2):
        raise AssertionError()
    data = owner.data[section]
    if name.startswith(".LCPI"):
        length = {".rodata.cst8": 8, ".rodata.cst16": 16}[section]
        value_bytes = data[value:value+length]
        if not (len(value_bytes) == length):
            raise AssertionError()
        return "constant:" + value_bytes.hex()
    if not (value == 0 and name.startswith(".data.rel.ro.")):
        raise AssertionError()
    if data == struct.pack("<5Q", 0, 8, 8, 0, 0):
        return "table"
    if not (len(data) == 24):
        raise AssertionError()
    return {(219, 20): "once", (40, 22): "record_site"}[struct.unpack_from("<II", data, 16)]


def inputs(build, original, groups):
    funcs, _ = P["sources"](build / "standard")
    result = {}
    for a, r in sorted(rows(original).items()):
        if r["dependency"]:
            continue
        (obj, sec), = [(b, s) for n, b, s in funcs if n == r["symbol"]]
        code = obj.data[sec]
        if not (sha(code) == r["source_body_sha256"]):
            raise AssertionError()
        fields = []
        for off, kind, add, (name, section, val) in obj.operands(sec):
            if not (add == -4 and code[off:off+4] == bytes(4)):
                raise AssertionError()
            key = role(kind, name, obj, section, val)
            fields.append(dict(offset=off, kind=kind, role=key))
        if not ([dict(offset=f["offset"], kind=f["kind"], addend=-4) for f in fields] == r["relocations"]):
            raise AssertionError()
        if not (all(sum(f["role"] == k for f in fields) == 1 for k in LOCAL)):
            raise AssertionError()
        closest = nearest(a, [g["shim"] for g in groups])
        region, = (i for i, g in enumerate(groups) if g["shim"] == closest)
        result[a] = (region, code, fields)
    if not (Counter(i for i, _, _ in result.values()) == {0: 1, 1: 2, 2: 1, 3: 4}):
        raise AssertionError()
    return result


def target(im, a, n):
    if not (im.exact_fde(a) == (a, a+n)):
        raise AssertionError()
    return P["read"](im, a, n)


def peer_map(im, inputs, omit):
    common, peers = {}, []
    for a, (i, code, fields) in inputs.items():
        if i == omit:
            continue
        peers.append(a)
        data = target(im, a, len(code))
        seen = set()
        for f in fields:
            key, pos = f["role"], f["offset"]
            if key in LOCAL or key == "work":
                continue
            dest = a + pos + 4 + struct.unpack_from("<i", data, pos)[0]
            if not (common.setdefault(key, dest) == dest):
                raise AssertionError()
            seen.add(key)
        if not (seen == common.keys()):
            raise AssertionError()
    if not (len(peers) >= 4):
        raise AssertionError()
    return common, peers


def link(a, code, fields, local, common):
    out, pending = bytearray(code), []
    for f in fields:
        p, key = f["offset"], f["role"]
        if key == "work":
            pending.append(dict(offset=p, kind=4, addend=-4))
            continue
        dest = local[key] if key in LOCAL else common[key]
        struct.pack_into("<i", out, p, dest - (a+p+4))
    return bytes(out), pending


def evaluate(im, registry, inputs, groups, survey, original):
    peers = []
    for i in range(4):
        bindings, witnesses = peer_map(im, inputs, i)
        if not (len(bindings) == 18 and (not peers or peers[0]["bindings"] == bindings)):
            raise AssertionError()
        peers.append(dict(bindings=bindings, witnesses=witnesses))
    records, previous, blob, counts = [], [], bytearray(), Counter()
    prior = rows(original)
    for a, (i, code, fields) in inputs.items():
        w, r = registry[a], prior[a]
        if not (w["component"] == "foundation" and "dependency" not in w):
            raise AssertionError()
        if not (w["source"]["body_sha256"] == sha(code) and w["end"] == a + len(code)):
            raise AssertionError()
        shared = peers[i]["bindings"]
        linked, pending = link(a, code, fields, groups[i], shared)
        raw = target(im, a, len(code))
        if not (sha(raw) == w["target_body_sha256"] == r["target_body_sha256"]):
            raise AssertionError()
        if not (compare(code, raw, r["relocations"]) == r["comparison"]):
            raise AssertionError()
        comp = compare(linked, raw, pending)
        if not (comp["relocation_qualified"] and comp["raw_equal"] == (not pending)):
            raise AssertionError()
        plan, controls = [], []
        for f, obs in zip(fields, r["bindings"], strict=True):
            p = f["offset"]
            if not (obs["offset"] == p):
                raise AssertionError()
            dest = a + p + 4 + struct.unpack_from("<i", raw, p)[0]
            if not (dest == obs["destination"]):
                raise AssertionError()
            if f["role"] == "work":
                if not (obs["external"] and dest in im.fde_ends and linked[p:p+4] == bytes(4)):
                    raise AssertionError()
                plan.append(dict(f, observed=dest))
                continue
            predicted = a + p + 4 + struct.unpack_from("<i", linked, p)[0]
            if not (predicted == dest):
                raise AssertionError()
            bad = bytearray(linked)
            struct.pack_into("<i", bad, p, dest + 8 - (a+p+4))
            negative = compare(bad, raw, pending)
            if not (not negative["relocation_qualified"]):
                raise AssertionError()
            plan.append(dict(f, predicted=predicted, observed=dest,
                             shift_diffs=negative["non_relocation_difference_offsets"]))
        variants = [(f"region-{j}", g) for j, g in enumerate(groups) if j != i]
        if i == 0:
            alt, = set(survey["tables"]) - {g["table"] for g in groups}
            if not (all(im.relative()[alt+k] == im.relative()[groups[0]["table"]+k] for k in (24, 32))):
                raise AssertionError()
            variants.append(("same-methods", dict(groups[0], table=alt)))
        for reason, group in variants:
            wrong, _ = link(a, code, fields, group, shared)
            result = compare(wrong, raw, pending)
            if not (not result["relocation_qualified"]):
                raise AssertionError()
            controls.append(dict(reason=reason, fields=group, code=wrong.hex(), comparison=result))
        print(hex(a), r["comparison"]["raw_equal_bytes"], "->", comp["raw_equal_bytes"], "/", len(code))
        records.append(dict(start=a, end=w["end"], id=w["id"], target_body_sha256=sha(raw),
                            source_body_sha256=sha(linked), source_offset=len(blob), region=i,
                            plan=plan, comparison=comp, relocations=pending, rejected=controls))
        previous.append(w)
        blob.extend(linked)
        counts.update(before=r["comparison"]["raw_equal_bytes"], after=comp["raw_equal_bytes"],
                      exact=int(comp["raw_equal"]), moved=len(fields)-len(pending), unknown=len(pending),
                      bytes=len(code), rejected=len(controls))
    print(dict(counts))
    if not (counts["exact"] == 2 and counts["moved"] == 248 and counts["unknown"] == 6):
        raise AssertionError()
    return dict(records=records, groups=groups, candidates=survey, peers=peers, counts=counts), previous, blob


def main():
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("base", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    im = load_image()
    if not (sha(im.blob) == TARGET and sha(args.base.read_bytes()) == BASE):
        raise AssertionError()
    registry = {w["start"]: w for w in json.loads(args.base.read_bytes())["windows"]
                if w["target"] == "node115"}
    original = json.loads((PRIOR / "records.json").read_bytes())
    if not (original["target_sha256"] == TARGET):
        raise AssertionError()
    helpers = {a: r for a, r in rows(original).items() if r["dependency"]}
    groups, survey = regions(im, helpers)
    prepared = inputs(args.build, original, groups)
    report, previous, code = evaluate(im, registry, prepared, groups, survey, original)
    changes = replay(im, args.build, original, registry)
    report.update(target_sha256=TARGET, base_sha256=BASE, metadata_changes=changes)
    for name, obj in (("comparison.json", report), ("previous.json", previous), ("placed.bin", code)):
        data = bytes(code) if obj is code else (json.dumps(obj, sort_keys=True, separators=(",", ":"))+"\n").encode()
        print(sha(data), name)
        if args.output:
            args.output.mkdir(parents=True, exist_ok=True)
            (args.output / name).write_bytes(data)
        else:
            if not (data == (HERE / name).read_bytes()):
                raise AssertionError()


if __name__ == "__main__":
    main()
