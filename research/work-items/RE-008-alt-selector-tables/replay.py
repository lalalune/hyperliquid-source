"""Re-link the #115 staking, EVM and consensus selector census from compiler tables."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
INFO = runpy.run_path(str(HERE.parent / "RE-015-alt-info-selector/replay.py"))
M, V = INFO["M"], INFO["V"]
check, sha, compare = M["check"], M["sha"], M["compare"]
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PREV = HERE.parent / "RE-001-node115-first-party-byte-census"
REPORT = str((HERE / "records.json").relative_to(ROOT))
CODE = str((HERE / "linked.bin").relative_to(ROOT))
SCOPE = {"consensus", "staking", "evm"}
# Held-out pairs by serialization format and error path, ordered by text address.
PAIRS = {
    "RMP fields": [(0x23bedd0, 0x23c0170), (0x36695a0, 0x3bd6950), (0x51766a0, 0x5176ba0)],
    "JSON fields": [(0x23beeb0, 0x23c0270), (0x36694a0, 0x3bd6a10)],
    "RMP variants": [(0x22e0520, 0x22e20d0), (0x3662730, 0x3666e10), (0x4d63590, 0x4d67530)],
    "JSON variants": [(0x23bc860, 0x23c6720), (0x36616b0, 0x3667180)],
}



def _restored(windows):
    """The registry windows with owners moved since this packet was built put back (RE-001 moved.py)."""
    import sys as _sys
    _sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-function-owners"))
    from moved import restore
    return restore(windows)

def group(r):
    fmt = "JSON" if "visit_str_json" in r["symbol"] else "RMP"
    return fmt + (" fields" if " fields " in r["label"] else " variants")


def peers(target, census):
    results = {}
    for family, pairs in PAIRS.items():
        results[family] = []
        for pair in pairs:
            calls = []
            for start in pair:
                r = census[start]
                check(group(r) == family and r["component"] not in SCOPE, "peer classification")
                rel = r["relocations"][-1]
                off = rel["offset"]
                check(target.fde_extent(start) == (start, r["end"]), "peer FDE")
                code = target.read(start, r["bytes"])
                check(sha(code) == r["target_body_sha256"] and code[off-1] == 0xe8
                      and rel["kind"] == 4 and rel["addend"] == -4, "peer call")
                dest = start + off + 4 + struct.unpack_from("<i", code, off)[0]
                target.fde_extent(dest)
                calls.append(dict(start=start, offset=off, destination=dest))
            check(calls[0]["destination"] == calls[1]["destination"], "peer disagreement")
            results[family].append(calls)
    return results


def compiler_keys(obj, rel):
    table = obj.symbols[rel["symbol"]]
    index = table["shndx"]
    section = obj.sections[index]
    check(section["name"].startswith(".data.rel.ro.") and table["value"] == 0
          and rel["kind"] == 2 and rel["addend"] == -4, "key slice")
    data = obj.body(section)
    keys = []
    for j in obj.relocations[index]:
        check(j["kind"] == 1 and j["offset"] == len(keys)*16, "slice entry")
        sy = obj.symbols[j["symbol"]]
        pos = sy["value"] + j["addend"]
        size, = struct.unpack_from("<Q", data, j["offset"]+8)
        text = obj.body(obj.sections[sy["shndx"]])[pos:pos+size]
        check(len(text) == size > 0, "string length")
        keys.append(text)
    check(len(keys)*16 == len(data), "slice size")
    return tuple(keys)


def tables(target, requests):
    ro = target.section(".rodata")
    blob = target.body(ro)
    relro = target.section(".data.rel.ro")
    pointers = defaultdict(list)
    for pos, addr in target.relative.items():
        if relro["addr"] <= pos < relro["addr"] + relro["size"]:
            pointers[addr].append(pos)
    result = {}
    for keys in requests:
        matches = []
        for addr in M["occurrences"](blob, keys[0], ro["addr"]):
            for base in pointers.get(addr, ()):
                for i, key in enumerate(keys):
                    at = base + 16*i
                    ptr = target.relative.get(at)
                    if (ptr is None or target.read(at+8, 8) != struct.pack("<Q", len(key))
                            or target.read(ptr, len(key)) != key):
                        break
                else:
                    matches.append(base)
        result[keys] = sorted(matches)
    return result


def resolve(target, obj, rows, witnesses):
    split = defaultdict(list)
    other = {}
    for a, r in rows.items():
        mod, method = re.search(r"([a-z_]+)\d+(visit_str_(?:rmp|json))", r["symbol"]).groups()
        fn = obj.function(mod, method)
        check(sha(fn["body"]) == r["source_body_sha256"], "compiler body")
        rel = fn["relocations"]
        for operand, prior in zip(rel, r["relocations"], strict=True):
            check(all(operand[k] == prior[k] for k in ("kind", "offset", "addend")), "object relocation")
        check(rel[-1]["kind"] == 4 and fn["body"][rel[-1]["offset"]-1] == 0xe8, "call site")
        keys = compiler_keys(obj, rel[-2])
        split[keys, group(r)].append(a)
        other[a] = M["operands"](obj, dict(fn, relocations=rel[:-2]))
    plans = M["resolve"](target, other)
    matches = tables(target, {keys for keys, _ in split})
    for (keys, family), starts in split.items():
        slots = matches[keys]
        check(len(starts) == len(slots) or (family.startswith("JSON") and len(starts) == 2 < len(slots)),
              "table multiplicity")
        for idx, a in enumerate(sorted(starts)):
            table, call = rows[a]["relocations"][-2:]
            # The fourth deposit table has a separate slice but shares the third RMP callee.
            pair = witnesses[family][min(idx, len(witnesses[family])-1)]
            plans[a].extend([
                dict(offset=table["offset"], kind="slice", destination=slots[idx],
                     choices=slots, keys=[k.decode() for k in keys]),
                dict(offset=call["offset"], kind=family, destination=pair[0]["destination"])])
    return plans


def replay(write):
    image = (ROOT / V["TARGET_REL"]).read_bytes()
    check(sha(image) == DIGEST, "wrong target")
    target = V["Target"](image)
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(version == V["RUSTC_VERSION"], "rustc")
    census = {r["start"]: r for r in json.loads((PREV / "census.json").read_bytes())["records"]}
    records = {a: r for a, r in census.items() if r["component"] in SCOPE and "visit_str_" in r["symbol"]}
    prior = (PREV / "bodies.bin").read_bytes()
    obj = INFO["build"]()
    if write:
        check(INFO["build"]().data == obj.data, "object drift")
    witnesses = peers(target, census)
    plans = resolve(target, obj, records, witnesses)
    registry = json.loads(M["REGISTRY"].read_bytes()) if write else V["byte_progress"].load_registry(ROOT)
    windows = registry["windows"] if write else _restored(registry["windows"])
    indices = {r["start"]: i for i, r in enumerate(windows)}
    linked, results = bytearray(), []
    for start, fields in sorted(plans.items()):
        r = records[start]
        i = indices[start]
        current = windows[i]
        old = current["prior_candidate"] if current["evidence"] == REPORT else current
        check(old["id"] == r["id"] and old["component"] == r["component"], "row identity")
        check(target.fde_extent(start) == (start, old["end"]) == (start, r["end"]), "extent")
        a = r["source_offset"]
        code = prior[a:a+r["bytes"]]
        check(sha(code) == old["source"]["body_sha256"] == r["source_body_sha256"], "prior body")
        body = bytearray(code)
        for f, rel in zip(fields, r["relocations"], strict=True):
            off = rel["offset"]
            check(off == f["offset"] and code[off:off+4] == bytes(4) and rel["addend"] == -4, "field")
            struct.pack_into("<i", body, off, f["destination"] - start - off - 4)
        native = target.read(start, len(body))
        check(sha(native) == old["target_body_sha256"] and native == body, hex(start))
        before = compare(code, native, r["relocations"])
        check(before["relocation_qualified"], "prior mask")
        for f in fields:
            bad = body.copy()
            bad[f["offset"]] ^= 8
            check(not compare(bad, native, [])["relocation_qualified"], "mutated field")
        bad = body.copy()
        bad[0] ^= 1
        check(not compare(bad, native, r["relocations"])["relocation_qualified"], "bad opcode")
        source = dict(path=CODE, encoding="binary", offset=len(linked), body_sha256=sha(body))
        new = dict(old, prior_candidate=old, source=source, evidence=REPORT, relocations=None)
        if write:
            windows[i] = new
        else:
            check(new == current, "registration drift")
        results.append(dict(id=r["id"], start=start, end=r["end"], fields=fields,
                            differences=before["raw_difference_offsets"], source=source))
        linked.extend(body)
    stats = dict(bytes=len(linked), gain=sum(len(r["differences"]) for r in results),
                 fields=sum(len(r["fields"]) for r in results),
                 components=dict(Counter(r["component"] for r in records.values())))
    report = dict(target_sha256=DIGEST, rustc=version, stats=stats, peers=witnesses, records=results)
    for path, data in [(REPORT, (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()), (CODE, linked)]:
        if write:
            (ROOT / path).write_bytes(data)
            registry["evidence_sha256"][path] = sha(data)
        else:
            check((ROOT / path).read_bytes() == data and registry["evidence_sha256"][path] == sha(data), path)
    if write:
        M["REGISTRY"].write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False, sort_keys=True)+"\n")
    print(HERE.name, DIGEST, version)
    print(json.dumps(stats, sort_keys=True), "all field and opcode mutations rejected")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    replay(parser.parse_args().write)
