"""Re-link the #115 staking field matchers using only compiler data and ELF data sections."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ORIGINAL = HERE.parent / "RE-008-node115-staking-state-field-visitors"
V = runpy.run_path(str(ORIGINAL / "verify.py"))
sha = V["sha256"]
compare = V["byte_progress"].compare
REGISTRY = ROOT / "research/byte-windows.json"
REPORT = str((HERE / "records.json").relative_to(ROOT))
CODE = str((HERE / "linked.bin").relative_to(ROOT))
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def check(ok, message):
    if not ok:
        raise ValueError(message)


def operands(obj, fn):
    """Extract the referenced constant, string, or switch arm offsets from ET_REL."""
    fields = []
    for r in fn["relocations"]:
        sym = obj.symbols[r["symbol"]]
        off = r["offset"] - fn["value"]
        check(fn["body"][off:off+4] == bytes(4), "nonzero compiler field")
        if r["kind"] == 9:
            check(not sym["shndx"] and r["addend"] == -4, "external slot")
            fields.append((off, "got", sym["name"]))
            continue
        idx = sym["shndx"]
        sec = obj.sections[idx]
        check(r["kind"] == 2 and sec["name"].startswith(".rodata"), "PC32 data")
        pos = sym["value"] + r["addend"] + 4
        blob = obj.body(sec)
        check(0 <= pos < len(blob), "operand extent")
        if sec["name"] == ".rodata.cst16":
            check(pos % 16 == 0 and pos + 16 <= len(blob), "constant alignment")
            fields.append((off, "simd", blob[pos:pos+16]))
        elif idx in obj.relocations:
            entries = {e["offset"]: e for e in obj.relocations[idx]}
            bases = {obj.symbols[q["symbol"]]["value"] + q["addend"] + 4 for q in fn["relocations"]
                     if obj.symbols[q["symbol"]]["shndx"] == idx}
            arms = []
            for at in range(pos, len(blob), 4):
                if at > pos and at in bases:
                    break
                entry = entries[at]
                block = obj.symbols[entry["symbol"]]
                check(entry["kind"] == 2 and block["shndx"] == fn["shndx"], "switch owner")
                arm = block["value"] + entry["addend"] - (at - pos) - fn["value"]
                check(0 <= arm < len(fn["body"]), "switch range")
                arms.append(arm)
            check(len(arms) > 1, "empty switch")
            fields.append((off, "switch", arms))
        else:
            fields.append((off, "key", blob[pos:]))
    return fields


def occurrences(blob, key, base):
    at = blob.find(key)
    while at >= 0:
        yield base + at
        at = blob.find(key, at + 1)


def resolve(target, requests):
    ro = target.section(".rodata")
    blob = target.body(ro)
    base = ro["addr"]
    # For each possible table base, the first signed word must resolve
    # to the first arm of a pending switch. Then compare every entry.
    first = defaultdict(list)
    for start, fields in requests.items():
        for off, kind, value in fields:
            if kind == "switch":
                first[start + value[0]].append((start, off, value))
    tables = defaultdict(list)
    for n, (delta,) in enumerate(struct.iter_unpack("<i", blob[:len(blob)//4*4])):
        addr = base + 4*n
        for start, off, arms in first.get(addr + delta, ()):
            table = struct.pack(f"<{len(arms)}i", *(start + arm - addr for arm in arms))
            if blob.startswith(table, 4*n):
                tables[start, off].append(addr)
    plans = defaultdict(list)
    pools = {}
    for start, fields in requests.items():
        switches = {off: tables[start, off] for off, kind, _ in fields if kind == "switch"}
        check(all(len(matches) == 1 for matches in switches.values()), "ambiguous switch")
        for off, kind, value in fields:
            if kind == "switch":
                dest, = switches[off]
                candidates = [dest]
            elif kind == "got":
                candidates = [p for p, name in target.glob_dat.items() if name == value]
                dest, = candidates
            else:
                if value not in pools:
                    pools[value] = list(occurrences(blob, value, base))
                candidates = pools[value]
                if kind == "simd":
                    dest = min(p for p in candidates if p % 16 == 0)
                else:
                    # Use this copy's own switch as a local data anchor.
                    anchor, = next(iter(switches.values()))
                    dest = min(candidates, key=lambda p: abs(p-anchor))
            plans[start].append(dict(offset=off, kind=kind, destination=dest, hits=len(candidates)))
    return plans


def replay(write):
    image = (ROOT / V["TARGET_REL"]).read_bytes()
    check(sha(image) == DIGEST, "wrong target")
    target = V["Target"](image)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as build:
        old_tmp = tempfile.tempdir
        try:
            tempfile.tempdir = build
            obj, version = V["build"](ROOT / V["SOURCE_REL"])
            if write:
                again, _ = V["build"](ROOT / V["SOURCE_REL"])
                check(again.data == obj.data, "object drift")
        finally:
            tempfile.tempdir = old_tmp
    requests, bodies = {}, {}
    for module, name, _, _, _, starts in V["PLAN"]:
        fn = obj.function(module, name)
        for start in starts:
            if fn["relocations"]:
                requests[start] = operands(obj, fn)
                bodies[start] = fn["body"]
    plans = resolve(target, requests)
    check(len(plans) == 36 and sum(map(len, plans.values())) == 189, "plan count")
    registry = json.loads(REGISTRY.read_bytes()) if write else V["byte_progress"].load_registry(ROOT)
    indices = {r["start"]: i for i, r in enumerate(registry["windows"])}
    originals = json.loads((ORIGINAL / "windows.json").read_bytes())
    prior = {r["start"]: r for r in originals["records"]}
    records, linked, kinds = [], bytearray(), Counter()
    gain = 0
    for start, fields in sorted(plans.items()):
        index = indices[start]
        current = registry["windows"][index]
        old = current["prior_candidate"] if current["evidence"] == REPORT else current
        record = prior[start]
        code = bodies[start]
        check(old["id"] == record["id"] and old["component"] == "staking" and
              old["source"]["body_sha256"] == sha(code) == record["source_body_sha256"], "prior candidate")
        check(target.fde_extent(start) == (start, start + len(code)) == (start, old["end"]), "extent")
        body = bytearray(code)
        check([f["offset"] for f in fields] == [r["offset"] for r in record["relocations"]], "fields")
        for f in fields:
            pos = f["offset"]
            struct.pack_into("<i", body, pos, f["destination"] - (start + pos + 4))
            kinds[f["kind"]] += 1
        native = target.read(start, len(code))
        check(sha(native) == old["target_body_sha256"] and body == native, hex(start))
        before = compare(code, native, record["relocations"])
        check(before["relocation_qualified"] and not before["raw_equal"], "old result")
        gain += len(before["raw_difference_offsets"])
        for f in fields:
            changed = body.copy()
            pos = f["offset"]
            struct.pack_into("<i", changed, pos, f["destination"] + 8 - (start + pos + 4))
            check(not compare(changed, native, [])["relocation_qualified"], "shift survived")
        changed = body.copy()
        changed[0] ^= 1
        check(not compare(changed, native, record["relocations"])["relocation_qualified"], "opcode survived")
        source = dict(path=CODE, encoding="binary", offset=len(linked), body_sha256=sha(body))
        new = dict(old, prior_candidate=old, source=source, evidence=REPORT, relocations=None)
        if write:
            registry["windows"][index] = new
        else:
            check(new == current, "registration drift")
        records.append(dict(id=old["id"], start=start, end=old["end"], source=source, fields=fields,
                            prior_differences=before["raw_difference_offsets"]))
        linked.extend(body)
    stats = dict(windows=len(records), bytes=len(linked), gain=gain, placed=kinds)
    report = dict(target_sha256=DIGEST, rustc=version, source_sha256=sha((ROOT / V["SOURCE_REL"]).read_bytes()),
                  stats=stats, records=records)
    for path, data in [(REPORT, (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()), (CODE, linked)]:
        if write:
            (ROOT / path).write_bytes(data)
            registry["evidence_sha256"][path] = sha(data)
        else:
            check((ROOT / path).read_bytes() == data and registry["evidence_sha256"][path] == sha(data), path)
    if write:
        REGISTRY.write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False, sort_keys=True)+"\n")
    print(HERE.name, DIGEST, version)
    print(json.dumps(stats, sort_keys=True))
    print("All field shifts and opcode mutations rejected")
    return stats


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    replay(parser.parse_args().write)
