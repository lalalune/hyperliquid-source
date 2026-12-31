"""Static #115 serializer placements using disjoint caller groups."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
P = runpy.run_path(str(HERE.parent / "RE-008-alt-serializer-reserve/replay.py"))
V, check, sha, compare = P["V"], P["check"], P["sha"], P["compare"]
OWNERS = runpy.run_path(str(HERE.parent / "RE-008-node115-consensus-owner-corrections/corrections.py"))["undo"]
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REPORT = f"research/work-items/{HERE.name}/linked-comparison.json"
CODE = f"research/work-items/{HERE.name}/linked.bin"
LOCATIONS = {"add": (2022, 9), "sub": (2032, 9), "unreachable_site": (664, 42)}
CALLEES = {"reserve": "do_reserve_and_handle", "slice": "BufMut$GT$9put_slice",
           "key": "serde_core..ser..SerializeMap$GT$13s"}

# Parallel placements from the same predecessor. Pin the complete active
# and replayed registry rows, in that order. Historical rows come from
# e2f0a6d879fb26e84f82cc548b3a8b8f18437097.
SIBLINGS = {
    0x29ac100: "bb14f5ad80bd9266df582ddd54c34b967fcc6bef560b6c003cb3316f57ce45b6",
    0x29ac350: "2632c43c5818ccae6e94cbc0bdc1032094417ee088c512fded55faee6cb279c3",
    0x2ed6430: "ce3b1c871a0757df3d9add13f98bdc4531c4db6fcb4c7561680b5794fa4ef1e4",
    0x2ed8120: "7bb50bbaaf2a0e3a5a29ed114a1889f7c056cbc42868ac9f2ddde302561d629d",
    0x2ed8270: "c76f9f8ca96b388bfe840b8e532432790390d33da19b0e1acc86eeecbac4e6b0",
}


def classify(code, field):
    """Recognize argument setup and result tests in unlinked compiler code."""
    off, kind = field["offset"], field["kind"]
    left, right = code[max(0, off-32):off], code[off+4:off+19]
    if kind == 4 and left.endswith(b"\xe8"):
        # Byte-sized elements with alignment one (r8d and ecx).
        if b"\x41\xb8\x01\0\0\0" in left and b"\xb9\x01\0\0\0" in left:
            return "reserve"
        # RIP-relative key in RSI, immediate length in EDX, stack discriminant.
        if (b"\x48\x8d\x35" + bytes(4) in left[-19:] and left[-6] == 0xba
                and right[:3] in (b"\x80\x7c\x24", b"\x80\x3c\x24")):
            return "key"
        if (left.endswith(bytes.fromhex("488d3500000000ba010000004889dfe8"))
                and right.startswith(b"\x4d\x85\xed")):
            return "slice"
    if kind == 2:
        # Two neighboring LEA RDI, Location / call [rip+...] cold blocks.
        pair = bytes.fromhex("488d3d00000000ff1500000000")
        if left.endswith(pair[:3]) and right == pair[7:] + pair[:9]:
            return "add"
        if left.endswith(pair + pair[:3]) and right.startswith(pair[7:9]):
            return "sub"
        # LEA RDI, message / LEA RDX, Location / MOV ESI, 40 / call.
        panic = bytes.fromhex("488d3d00000000488d1500000000be28000000ff15")
        if left.endswith(panic[:3]) and right.startswith(panic[7:]):
            return "unreachable"
        if left.endswith(panic[:10]) and right.startswith(panic[14:]):
            return "unreachable_site"
    return None


def bracket(hits, start):
    below = max((x for x in hits if x[0] < start), default=None)
    above = min((x for x in hits if x[0] > start), default=None)
    if below and above and below[2] == above[2]:
        return below, above
    return None


def witnesses(t, sources):
    peers, reserve = {}, []
    for a, (r, code) in sources.items():
        if r["component"] in P["SCOPE"] | {"info-api"}:
            continue
        native = t.read(a, len(code))
        check(t.fde_extent(a) == (a, r["end"]) and sha(native) == r["target_body_sha256"], "peer")
        check(compare(code, native, r["relocations"])["relocation_qualified"], "peer mask")
        calls = defaultdict(list)
        for f in r["relocations"]:
            role = classify(code, f)
            if role:
                o = f["offset"]
                check(f["addend"] == -4 and f["width"] == 4, "peer field")
                dest = a+o+4 + struct.unpack_from("<i", native, o)[0]
                calls[role].append((a, o, dest))
        if calls["reserve"]:
            check(len({h[2] for h in calls["reserve"]}) == 1, "conflicting reserve calls")
            reserve.append(calls["reserve"][0])
            peers[a] = calls
    groups = defaultdict(list)
    for a, _, dest in sorted(reserve):
        for role, hits in peers[a].items():
            for hit in hits:
                groups[dest, role].append(hit)
    return reserve, groups


def validate(t, index, role, dest):
    if role in CALLEES:
        row = index[dest]
        check(CALLEES[role] in row["label"] and t.fde_extent(dest) == (dest, row["end"]), "callee")
    elif role in LOCATIONS:
        n, line, col = struct.unpack("<QII", t.read(dest+8, 16))
        check((line, col) == LOCATIONS[role] and
              t.read(t.relative[dest], n).endswith(b"z_vendor/serde_json/src/ser.rs"), "location")
    else:
        check(role == "unreachable" and t.read(dest, 40) == b"internal error: entered unreachable code",
              "panic string")


def predict(t, sources, index, rows):
    reserve, groups = witnesses(t, sources)
    plans = {}
    for r in rows:
        a = r["start"]
        pair = bracket(reserve, a)
        if not pair:
            continue
        group = pair[0][2]
        fields = []
        for f in r["relocations"]:
            role = classify(sources[a][1], f)
            if not role:
                continue
            hits = groups[group, role]
            if role in ("add", "sub"):
                # The pretty-print depth counters have more Location copies
                # than reserve has code copies. Require agreement on both sides.
                hits = bracket(hits, a)
            if not hits:
                continue
            dest = P["unanimous"](hits)
            if dest is None:
                continue
            validate(t, index, role, dest)
            two = [hits[0], next(h for h in hits if h[0] != hits[0][0])]
            fields.append(dict(offset=f["offset"], role=role, destination=dest,
                               witnesses=[h[:2] for h in two], callers=len({h[0] for h in hits})))
        if fields:
            plans[a] = (pair, fields)
    return plans


def replay(write=False):
    image = (ROOT / V["TARGET_REL"]).read_bytes()
    check(sha(image) == DIGEST, "wrong target")
    t = V["Target"](image)
    registry = ROOT / "research/byte-windows.json"
    reg = json.loads(registry.read_bytes()) if write else OWNERS(V["byte_progress"].load_registry(ROOT))
    windows = reg["windows"]
    indices = {r["start"]: i for i, r in enumerate(windows)}
    source = (ROOT / P["CODE"]).read_bytes()
    previous = (ROOT / P["REPORT"]).read_bytes()
    for path, data in [(P["CODE"], source), (P["REPORT"], previous)]:
        check(sha(data) == reg["evidence_sha256"][path], "prior packet digest")
    rows = json.loads(previous)["records"]
    originals = P["candidates"]()
    plans = predict(t, originals, {r["start"]: r for r in windows}, rows)
    linked, results, stats, roles = bytearray(), [], Counter(), Counter()
    for r in rows:
        a, b = r["start"], r["end"]
        if a not in plans:
            continue
        i = indices[a]
        current = windows[i]
        while (("relocations-wave" in current.get("evidence", "") or current.get("evidence", "").endswith(("-relocations-final/comparison.json", "-relocation-fields/records.json")))
               and "prior_candidate" in current):
            nxt = current["prior_candidate"]
            check((nxt["start"], nxt["end"], nxt["target_body_sha256"]) ==
                  (current["start"], current["end"], current["target_body_sha256"]), "wave identity")
            current = nxt
        if not write:
            current = P["former_owner"](current)
        if current["evidence"] == P["PEER"]:
            current = P["predecessor"](current, REPORT, write)
        if a in SIBLINGS:
            check(not write, "cannot overwrite parallel placement")
        old = current["prior_candidate"] if current["evidence"] == REPORT or a in SIBLINGS else current
        check(old["evidence"] == P["REPORT"] and old["id"] == r["id"], "prior candidate")
        check(t.fde_extent(a) == (a, b) == (old["start"], old["end"]), "extent")
        pos = r["source_offset"]
        raw = source[pos:pos+b-a]
        check(sha(raw) == r["source_body_sha256"] == old["source"]["body_sha256"], "rebuild input")
        pair, fields = plans[a]
        body = bytearray(raw)
        pending = {f["offset"]: f for f in r["relocations"]}
        for field in fields:
            o = field["offset"]
            f = pending.pop(o)
            check(f["addend"] == -4 and f["width"] == 4 and raw[o:o+4] == bytes(4), "operand")
            struct.pack_into("<i", body, o, field["destination"]-a-o-4)
            roles[field["role"]] += 1
        residual = list(pending.values())
        native = t.read(a, len(body))
        check(sha(native) == old["target_body_sha256"] == originals[a][0]["target_body_sha256"], "native")
        before = compare(raw, native, r["relocations"])
        after = compare(body, native, residual)
        check(before["relocation_qualified"] and after["relocation_qualified"], hex(a))
        check(before["relocation_bytes"] - after["relocation_bytes"] == 4*len(fields), "mask size")
        reverse = body.copy()
        for f in fields:
            o = f["offset"]
            reverse[o:o+4] = bytes(4)
            bad = body.copy()
            bad[o] ^= 8
            check(not compare(bad, native, residual)["relocation_qualified"], "mutated placement")
        check(reverse == raw, "reversal")
        bad = body.copy()
        bad[0] ^= 1
        check(not compare(bad, native, residual)["relocation_qualified"], "opcode")
        src = dict(path=CODE, encoding="binary", offset=len(linked), body_sha256=sha(body))
        ref = dict(path=REPORT, pointer=["records", len(results), "relocations"]) if residual else None
        new = dict(old, prior_candidate=old, source=src, evidence=REPORT, relocations=ref)
        if a in SIBLINGS:
            P["check_pair"](current, new, SIBLINGS[a])
        elif write:
            windows[i] = new
        else:
            check(dict(new, component=current["component"], label=current["label"]) == current, "registration drift")
        results.append(dict(id=old["id"], start=a, end=b, brackets=pair, fields=fields,
                            source_body_sha256=sha(body), source_offset=len(linked), relocations=residual,
                            raw_difference_offsets=after["raw_difference_offsets"]))
        stats.update(windows=1, exact=int(after["raw_equal"]), fields=len(fields),
                     gain=after["raw_equal_bytes"]-before["raw_equal_bytes"], masked=len(residual))
        linked.extend(body)
    stats["bytes"] = len(linked)
    report = dict(target_sha256=DIGEST, stats=stats, roles=roles, records=results)
    for path, data in [(REPORT, (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()), (CODE, linked)]:
        if write:
            (ROOT / path).write_bytes(data)
            reg["evidence_sha256"][path] = sha(data)
        else:
            check((ROOT / path).read_bytes() == data and reg["evidence_sha256"][path] == sha(data), path)
    if write:
        registry.write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=False, sort_keys=True)+"\n")
    print(HERE.name, DIGEST, dict(stats), dict(roles), "mutation and reversal controls passed")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    replay(parser.parse_args().write)
