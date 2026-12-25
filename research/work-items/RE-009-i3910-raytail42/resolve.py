"""Retrospective exterior tests for the two misses, five holdouts and the sibling."""

from bisect import bisect_right
import csv
from copy import deepcopy
import json
from pathlib import Path
import re
import struct

import forecast
from measure import FROZEN
from witness import Exterior, HERE, TARGET, encode, one, require, sha

PACKETS = Path("research/work-items")
COMPILER = "da722342a6c2fa77ab85770e8a56711dbb232eeeb72d23c337ebe52ba5e67da0"
DIRECT = "ad4728462d5d4d4636474852d67d469c1bcd4b725e90634064612ccf18a4d669"
CALLER = "d8498159f18534d3aaf8cf0b64b081d0ca63dbd777aa030287385c284fc4dc52"


def packet(tag, name):
    return PACKETS / ("RE-009-i3910-" + tag) / name


def read(path, digest):
    data = path.read_bytes()
    require(sha(data) == digest, "pin " + path.name)
    return json.loads(data)


def run(x, a):
    """Maximal run of 40-byte descriptors containing a."""
    require(a in x.vt, "no receiver")
    while a-40 in x.vt:
        a -= 40
    result = []
    while a in x.vt:
        result.append(a)
        a += 40
    return result


def users(x, anchors):
    """Locate RIP-relative LEAs using the two runs. Confirm with full-FDE decode."""
    refs = set()
    text = x.section(".text")
    base = x.e.secs[".text"]["address"]
    # Scan from the opcode byte, independently of REX.
    for m in re.compile(b"\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]").finditer(text, 0, len(text)-4):
        p = base + m.start()
        if p + 6 + struct.unpack_from("<i", text, m.start()+2)[0] not in anchors:
            continue
        a = x.starts[bisect_right(x.starts, p)-1]
        if a not in x.held and a <= p and p+6 <= a+x.n(a) and anchors.intersection(x.methods(a)):
            refs.add(a)
    return {a: x.methods(a) for a in sorted(refs)}


def leave_out(x, group):
    results = []
    for a, methods in group.items():
        outside = {t for k, ts in group.items() if k != a for t in ts}
        for t in set(methods):
            choices = {p for p in outside if x.table(p) == x.table(t)}
            if len(choices) == 1:
                results.append((a, t, next(iter(choices))))
    return dict(issued=len(results), hits=sum(t == u for _, t, u in results),
                missed=[list(map(hex, row)) for row in results if row[1] != row[2]])


def classified(x, wide):
    proof = json.loads(packet("fieldtypes43", "proof.json").read_bytes())
    require(proof["target_sha256"] == TARGET and proof["omitted_fde"] == "0x37146b0", "type evidence")
    with packet("fieldtypes43", "types.tsv").open() as f:
        fields = list(csv.DictReader(f, delimiter="\t"))
    layout = json.loads(packet("fieldtypes43", "layout.json").read_bytes())["arrays"]["BYTES"]
    offsets = [int(k["offset"], 16) for k in fields]
    require(layout == [336, 8, *offsets] and len(fields) == 22, "type-specific layout")
    require({k["key"]: k["offset"] for k in fields} ==
            {k: v["offset"] for k, v in proof["writer"].items()}, "writer load offsets")
    # First occurrence of each distinct model type matches a fresh LEA.
    new = {}
    for f in fields:
        new.setdefault(f["model"], f)
    code = list(x.md.disasm(bytes.fromhex(wide["code"]), 0))
    moves = [i for i in code if i.mnemonic == "lea"]
    actual = [i.disp for i in moves if "[rdi" in i.op_str]
    last = one((i for i in code if i.mnemonic == "add" and i.op_str.startswith("rdi, ")), "last field")
    require(actual + [last.operands[1].imm] == [p for p in offsets if p != 0], "compiler offset sequence")
    places = [i.address+i.disp_offset for i in moves if "[rip" in i.op_str]
    require(len(new) == 12 and places == [p for p, kind, _ in wide["fields"] if kind == 2],
            "twelve unique descriptors")
    issue = dict(zip(new, places, strict=True))
    require([issue[k] for k in ("bool", "usize", "f64", "UsdcNtl(u64)")] == [32, 107, 270, 528],
            "four withheld typed fields")
    # Restrict to visitors which also reference one of the two contiguous
    # descriptor runs shared with the wide record or its ten-field sibling.
    fresh = x.run([8, 8, 48, 88, 16, 24, 32])
    ten = x.methods(0x3715CD0)
    first, second = run(x, fresh[0]), run(x, ten[3])
    require(set(fresh) <= set(first) and set(ten[3:]) <= set(second)
            and second[0] == first[-1] + 32, "neighbouring descriptor runs")
    cohort = users(x, set(first + second))
    require(len(cohort) == 20, "exterior cohort count")
    low, high = forecast.launch(x)
    chosen, observations = {}, {}
    for key, op in (("bool", "movzx ecx, byte ptr [rdi]"), ("usize", "mov rcx, qword ptr [rdi]"),
                    ("f64", "movsd xmm0, qword ptr [rdi]"), ("UsdcNtl(u64)", None)):
        if op:
            sibling = proof["exchange_controls"][new[key]["other_user"]]
            table = int(sibling["table"], 16)
            require(table in low and x.table(table)[3:] ==
                    (int(sibling["visitor"], 16), int(sibling["constructor"], 16)), "typed exchange user")
            require(any(i.mnemonic + " " + i.op_str == op for i in x.frame(x.table(table)[3])),
                    "typed primitive read")
        else:
            pvs = proof["pvs"]
            require([low[22], high[22]] == [int(pvs[k], 16) for k in ("parent", "sibling")],
                    "pvs ordinal")
            visitor = x.table(low[22])[3]
            require(visitor == x.table(high[22])[3], "parallel pvs")
            table = one(x.methods(visitor), "pvs units")
            word, empty = x.methods(x.table(table)[3])
            require(x.table(word) == x.table(chosen[issue["usize"]]) and x.table(empty)[:3] == (0, 1, 0),
                    "qword with empty tag")
        candidates = [p for p in x.vt if x.vt[p] == x.table(table)]
        local = [(a, p) for a, ts in cohort.items() for p in ts if p in candidates]
        dest = one({p for _, p in local}, "cohort method identity")
        require(len(candidates) > 1, "global duplicates")
        chosen[issue[key]] = dest
        observations[key] = dict(table=hex(table), alternatives=list(map(hex, sorted(candidates))),
                                 peers=[[hex(a), hex(p)] for a, p in local])
    return chosen, dict(cohort=list(map(hex, cohort)), runs=[list(map(hex, b)) for b in (first, second)],
                        matches=observations, leave_out=leave_out(x, cohort))


def matching(x, obj):
    """Full length, exact fixed bytes. Never read the two 101-byte records."""
    code = bytes.fromhex(obj["body"])
    fields = [p for p, *_ in obj["fields"]]
    require(all(code[p:p+4] == bytes(4) for p in fields), "ET_REL code")
    hits = []
    for a in x.by_size[len(code)]:
        b = bytearray(x.body(a))
        for k in fields:
            b[k:k+4] = bytes(4)
        if b == code:
            hits.append(a)
    return hits


def twins(x, compiler):
    # The source-only twin test cannot determine payload size. Demand the
    # direct companion in the same compilation as the outlined record.
    models = read(packet("raygroup43", "inline.json"), DIRECT)
    require(len(models) == 12, "direct companion controls")
    high = forecast.SECOND
    for index in (15, 1, 1, 1):
        high = forecast.descend(x, high, index)
    root = x.table(x.methods(high)[5])
    j = x.starts.index(root[4])
    direct = x.starts[j+1:j+3]
    require(root[3] == direct[1] and all(x.n(p) == 164 for p in direct), "upper companions")
    passing, controls = [], {}
    for k, build in sorted(models.items()):
        paired = build["paired"]
        hits = matching(x, paired)
        controls[k] = dict(length=len(paired["body"]) // 2, fields=len(paired["fields"]),
                           matches=list(map(hex, hits)))
        if set(direct) <= set(hits) and "caller" in build:
            passing.append(k)
    name = one(passing, "direct and outlined")
    require(name == "small-external-outlined", "small receiver control")
    require(sum(set(map(hex, direct)) <= set(v["matches"]) for v in controls.values()) == 4,
            "three solo controls also reproduce both direct FDEs")
    build = models[name]
    caller = build["caller"]
    group_name = caller["fields"][-1][1].removeprefix(".text.")
    require(caller["fields"][-1][0] == 92, "group position")
    callee = build[group_name]
    group = one(matching(x, callee), "whole two-slot helper")
    require(x.n(group) == 311 and not callee["fields"], "no helper relocations")
    for case in ("pair-small", "pair-large"):
        helper, left, right = compiler[case]
        require(callee["body"] == helper["code"] and caller["body"] == left["code"] == right["code"],
                "caller and helper in separate twin model")
        require(left["fields"] == right["fields"] == [[p, ty, add] for p, _, ty, add in caller["fields"]],
                "compiler operand coordinates")
    return group, dict(controls=controls, companions=list(map(hex, direct)), selected=name,
                       matches101=list(map(hex, matching(x, caller))), helper=hex(group),
                       helper_sha256=sha(x.body(group)))


def callback(x):
    # Supplemental held-parent test. Read only the allowed exterior callback.
    report = read(packet("locusjob43", "caller.json"), CALLER)
    roles = read(packet("locusjob43", "prediction.json"),
                 "8083820ae13c95c764dde6794634e9511860db6a6fbe850c1238f7b849da8ca9")
    root, cb, alt = report["fixed"]
    require(report["node"] == roles["target"] == TARGET, "callback identity")
    require(root["start"] == 0x3D2A000 and (root["size"], cb["size"], alt["size"]) == (1314, 151, 137),
            "distinct helper shapes")
    require(root["excluded"][-1] == 1302 and len(root["excluded"]) == 17, "excluded parent fields")
    for r in (root, cb, alt):
        require(r["hits"] == [r["start"]], "unique fixed shape")
    parent, many = report["arity"]
    require([parent["call"], many["call"]] == [1302, 185] and [parent["edx"], many["edx"]] == [16, 59],
            "payload counts")
    require(parent["symbol"] == many["symbol"] == one(roles["graph"]["loci"], "callback symbol"),
            "same callback name across arities")
    row = one((r for r in roles["records"] if r["role"] == "callback"), "callback body")
    a = row["start"]
    require(sha(x.body(a)) == row["sha256"] and cb["start"] == a, "exterior callback placement")
    require([r["offset"] for r in row["fields"]] == cb["excluded"], "callback fixed bytes")
    require(not report["outside"]["raw"][str(a)] and not report["outside"]["datarefs"][str(a)],
            "direct liveness corroborator")
    require(x.call_at(forecast.SECOND, 4599) == alt["start"], "first pilot reused upper callback")
    return a, dict(fixed=root, symbol=parent["symbol"], selected=hex(a), alternate=hex(alt["start"]))


def resolve(fill):
    # Replay the unmodified first pilot before deriving the supplementary evidence.
    plan = forecast.predict(fill)
    require(sha(encode(plan)) == FROZEN, "original forecast")
    x = Exterior(fill)
    compiler = read(HERE / "compiler.json", COMPILER)
    q, kind = classified(x, compiler["loop-large"][0])
    helper, direct = twins(x, compiler)
    job, symbol = callback(x)
    fixes = {(0x37146B0, k): v for k, v in q.items()}
    fixes[0x2600B50, 92] = helper
    fixes[0x3D2A000, 1302] = job
    rows = deepcopy(plan["rows"])
    for r in rows:
        k = int(r["root"], 16), r["offset"]
        if k in fixes:
            r["destination"] = hex(fixes.pop(k))
    require(not fixes, "missing operand")
    for r in list(rows):
        if r["root"] == "0x2600b50":
            rows.append(dict(r, root="0x2600ae0"))
    require(len(rows) == 83 and sum(r["destination"] is None for r in rows) == 2,
            "sibling and two remaining zero-size fields")
    for a in x.held:
        try:
            x.body(a)
        except ValueError:
            continue
        raise ValueError("held body became readable")
    return dict(rows=rows, types=kind, pair=direct, locus=symbol, witnesses=x.transcript())


if __name__ == "__main__":
    corrected = encode(resolve(0))
    require(corrected == encode(resolve(204)), "resolution uses held text")
    with (HERE / "resolved.json").open("xb") as f:
        f.write(corrected)
    print(sha(corrected), "resolved.json")
