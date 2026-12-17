"""Static #115 serialization. Place runtime references using disjoint compiler peers."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
M = runpy.run_path(str(HERE.parent / "RE-008-alt-staking-field-placement/replay.py"))
V, check, sha, compare = M["V"], M["check"], M["sha"], M["compare"]
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REPORT = str((HERE / "linked-comparison.json").relative_to(ROOT))
CODE = str((HERE / "linked.bin").relative_to(ROOT))
SCOPE = {"evm", "staking", "consensus"}


def candidates():
    result = {}
    for suffix in ("", "-wave2", "-wave3", "-wave4", "-wave5"):
        folder = HERE.parent / f"RE-001-node115-first-party-serialize{suffix}-census"
        bodies = (folder / "bodies.bin").read_bytes()
        for r in json.loads((folder / "records.json").read_bytes())["records"]:
            a = r["start"]
            pos = r["source_offset"]
            code = bodies[pos:pos + r["end"] - a]
            check(sha(code) == r["source_body_sha256"] and a not in result, "compiler input")
            result[a] = (r, code)
    return result


def signature(a, code, rel):
    # GOT slots are shared. Direct helper copies vary between text regions.
    off = rel["offset"]
    if rel["kind"] not in (4, 9):
        return None
    region = 0 if rel["kind"] == 9 else (a >= 0x2f00000) + (a >= 0x47d0000)
    return rel["kind"], region, code[max(0, off-12):off], code[off+4:off+16]


def index_peers(target, sources):
    peers = defaultdict(list)
    for start, (r, code) in sources.items():
        if r["component"] in SCOPE or r["component"] == "info-api":
            continue
        native = target.read(start, len(code))
        check(sha(native) == r["target_body_sha256"] and target.fde_extent(start) == (start, r["end"]),
              "peer identity")
        check(compare(code, native, r["relocations"])["relocation_qualified"], "peer mismatch")
        for rel in r["relocations"]:
            key = signature(start, code, rel)
            if key is not None:
                off = rel["offset"]
                check(rel["addend"] == -4, "peer addend")
                dest = start + off + 4 + struct.unpack_from("<i", native, off)[0]
                peers[key].append((start, off, dest))
    return peers


def unanimous(hits):
    if len({h[0] for h in hits}) < 2 or len({h[2] for h in hits}) != 1:
        return None
    return hits[0][2]


def plan(target, sources, windows):
    peers = index_peers(target, sources)
    plans = {}
    for a, (r, code) in sources.items():
        if r["component"] not in SCOPE:
            continue
        fields = []
        for rel in r["relocations"]:
            hits = peers.get(signature(a, code, rel), ())
            dest = unanimous(hits)
            if dest is None:
                continue
            off = rel["offset"]
            check(rel["addend"] == -4 and rel["width"] == 4 and code[off:off+4] == bytes(4), "operand")
            if rel["kind"] == 4:
                label = windows.get(dest, {}).get("label", "")
                if "RawVecInner" not in label or "do_reserve_and_handle" not in label:
                    continue
                check(code[off-1] == 0xe8, "reserve opcode")
                target.fde_extent(dest)
                role = "RawVec reserve"
            else:
                check(code[off-2:off] == b"\xff\x15" or code[off-3:off] == b"\x48\x8b\x2d", "GOT opcode")
                role = target.glob_dat.get(dest)
                if role is None:
                    label = windows[target.relative[dest]]["label"]
                    role, = [name for name in ("overflow_panic3add", "panic_const_sub_overflow",
                                               "panicking5panic", "Error6syntax") if name in label]
                else:
                    check(role == "memcpy", "external symbol")
            pair = [hits[0], next(h for h in hits if h[0] != hits[0][0])]
            fields.append(dict(offset=off, destination=dest, role=role, witnesses=[h[:2] for h in pair],
                               peer_count=len({h[0] for h in hits})))
        if fields:
            plans[a] = fields
    return plans


def replay(write):
    image = (ROOT / V["TARGET_REL"]).read_bytes()
    check(sha(image) == DIGEST, "wrong target")
    target = V["Target"](image)
    registry = json.loads(M["REGISTRY"].read_bytes())
    windows = registry["windows"]
    indices = {r["start"]: i for i, r in enumerate(windows)}
    sources = candidates()
    plans = plan(target, sources, {r["start"]: r for r in windows})
    linked, results, stats = bytearray(), [], Counter()
    for start, fields in sorted(plans.items()):
        r, code = sources[start]
        i = indices[start]
        current = windows[i]
        if current["evidence"] == "research/work-items/RE-008-alt-serializer-abi/linked-comparison.json":
            check(not write, "cannot overwrite later serializer placements")
            prior = current["prior_candidate"]
            for name in ("id", "component", "target", "start", "end", "target_body_sha256"):
                check(prior[name] == current[name], "replacement identity")
            check(prior["evidence"] == REPORT, "missing reserve candidate")
            current = prior
        old = current["prior_candidate"] if current["evidence"] == REPORT else current
        check(old["source"]["body_sha256"] == sha(code) and r["component"] == old["component"], "registry")
        check(target.fde_extent(start) == (start, old["end"]) == (start, r["end"]), "extent")
        body = bytearray(code)
        offsets = {f["offset"] for f in fields}
        residual = [rel for rel in r["relocations"] if rel["offset"] not in offsets]
        for f in fields:
            off = f["offset"]
            struct.pack_into("<i", body, off, f["destination"] - start - off - 4)
        native = target.read(start, len(body))
        check(sha(native) == old["target_body_sha256"] == r["target_body_sha256"], "native")
        before = compare(code, native, r["relocations"])
        after = compare(body, native, residual)
        check(before["relocation_qualified"] and after["relocation_qualified"], hex(start))
        check(before["relocation_bytes"] - after["relocation_bytes"] == 4*len(fields), "mask size")
        for f in fields:
            bad = body.copy()
            bad[f["offset"]] ^= 8
            check(not compare(bad, native, residual)["relocation_qualified"], "mutated placement")
        bad = body.copy()
        bad[0] ^= 1
        check(not compare(bad, native, residual)["relocation_qualified"], "bad opcode")
        source = dict(path=CODE, encoding="binary", offset=len(linked), body_sha256=sha(body))
        ref = dict(path=REPORT, pointer=["records", len(results), "relocations"]) if residual else None
        new = dict(old, prior_candidate=old, source=source, evidence=REPORT, relocations=ref)
        if write:
            windows[i] = new
        else:
            check(new == current, "registration drift")
        results.append(dict(id=r.get("id", old["id"]), start=start, end=r["end"], fields=fields,
                            source_body_sha256=sha(body), source_offset=len(linked), relocations=residual,
                            raw_difference_offsets=after["raw_difference_offsets"]))
        stats.update(windows=1, exact=int(after["raw_equal"]), fields=len(fields),
                     gain=after["raw_equal_bytes"]-before["raw_equal_bytes"], masked=len(residual))
        linked.extend(body)
    stats["bytes"] = len(linked)
    report = dict(target_sha256=DIGEST, stats=stats, records=results)
    for path, data in [(REPORT, (json.dumps(report, separators=(",", ":"))+"\n").encode()), (CODE, linked)]:
        if write:
            (ROOT / path).write_bytes(data)
            registry["evidence_sha256"][path] = sha(data)
        else:
            check((ROOT / path).read_bytes() == data and registry["evidence_sha256"][path] == sha(data), path)
    if write:
        M["REGISTRY"].write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False)+"\n")
    print(HERE.name, DIGEST)
    print(json.dumps(stats), "all field and opcode mutations rejected")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    replay(parser.parse_args().write)
