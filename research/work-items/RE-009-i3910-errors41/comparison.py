"""Compare full subjects and complete relocation lists. No operand credit."""
import json
from collections import defaultdict
from copy import deepcopy

from tables import (flow, require, sha, masked, signature, only, model_key,
                    report_key, check_identity, check_layout, check_table)


def frame(shape):
    return json.loads(json.dumps({k: v.hex() if isinstance(v, bytes) else v
                                  for k, v in shape.items() if k != "start"}))


def compare(x, a, model):
    n, fields, raw = signature(model)
    x.record(a)
    linked = x.code(a)
    comparison = dict(start=hex(a), actual=len(linked), compiled=n,
                      compiled_sha256=sha(raw), sha256=sha(linked), fields=fields)
    if n == len(linked):
        native = masked(linked, fields)
        rels = {}
        for f in model["fields"]:
            require(f["kind"] in (2, 4, 9) and f["addend"] == -4, "ET_REL comparison")
            slot = x.target(a, f["offset"])
            rels[hex(f["offset"])] = [hex(slot), hex(x.rel[slot]) if slot in x.rel else None]
        comparison.update(observed=rels, raw_equal=sum(i == j for i, j in zip(raw, linked)),
                          unmasked=n-4*len(fields), differences=[i for i, (p, q)
                          in enumerate(zip(raw, native)) if p != q])
    got = frame(x.elf.frame(a))
    expected = model["frame"]
    diff = [k for k, v in expected.items() if v != got[k]]
    comparison.update(frame_differences=diff)
    if "cfa" in diff:
        first, second = bytes.fromhex(got["cfa"]), bytes.fromhex(expected["cfa"])
        comparison["terminal_padding"] = (len(second)-len(first)
                                          if first[:flow.u.program_end(first)] ==
                                          second[:flow.u.program_end(second)] else None)
    return comparison


def verify_positive(c):
    require(c.get("differences") == [], "compiler body")
    require(not c["frame_differences"] or
            (c["frame_differences"] == ["cfa"] and abs(c.get("terminal_padding") or 0) == 4), "frame mismatch")


def residuals(x):
    # Compare within each build. There is no concatenation across profiles.
    full = {}
    for table, row in x.tables.items():
        tag = row["tag"]
        if not tag:
            continue
        ctor = int(only(init["start"] for init in row["constructors"] if not init["inline"]), 16)
        nodes = list(map(lambda m: int(m, 16), row["methods"]))
        full[table] = {}
        for label, profile in x.compiler.items():
            model = profile["types"][tag]
            check_identity(report_key(row), model_key(model))
            require(all(model[k]["layout"] == row[k]["layout"] for k in ("inner", "outer")), "typed sizes")
            tests = [compare(x, ctor, model["construct"])] + [
                compare(x, a, m) for a, m in zip(nodes, model["methods"])]
            full[table][label] = dict(sizes=[c["compiled"] for c in tests],
                                      mismatches=[len(c["differences"]) if "differences" in c
                                                  else None for c in tests])
    return full


def chains(x):
    previous = {r["vtable"]: int(key, 16) for key, r in x.previous["debug"]["producers"].items()
                if "vtable" in r}
    selected = {**previous, "0x6444bb8": 0x2A020B0}
    require(len(selected) == 6, "five prior constructors and the join report")
    output = {}
    for addr, expected in selected.items():
        row = x.tables[addr]
        tag = row["tag"]
        profile = "short" if addr == "0x6444bb8" else "main"
        model = x.compiler[profile]["types"][tag]
        check_identity(report_key(row), model_key(model))
        first = only(init for init in row["constructors"] if not init["inline"])
        require(first["start"] == hex(expected), "producer")
        a = int(first["start"], 16)
        methods = [int(z, 16) for z in row["methods"]]
        subject = dict(constructor=compare(x, a, model["construct"]))
        for k, (m, role) in enumerate(zip(methods, model["methods"])):
            subject["method_" + str(k)] = compare(x, m, role)
        for typ in ("inner", "outer"):
            subject[typ] = compare(x, int(row[typ]["slots"][7], 16), model[typ]["type_id"])
        rels = model["construct"]["fields"]
        require(len(rels) == 6 and rels[0]["kind"] == 2 and x.target(a, rels[0]["offset"]) == int(addr, 16),
                "table displacement")
        observed = [x.target(a, f["offset"]) for f in rels]
        require(observed[1:3] == [0x64DF480, 0x64DF490] and observed[4:] == [0x63F0A50, 0x64DF4C0] and
                [x.rel[r] for r in observed[1:3]+observed[5:]] == [0x6355830, 0x141E251, 0x1680CAB],
                "allocator, allocation failure, resume and cleanup panic")
        subject["allocation_failure_cleanup"] = compare(x, observed[3], model["cleanup"])
        for test in subject.values():
            verify_positive(test)
        output[addr] = dict(tag=tag, profile=profile, drop=hex(methods[0]), subjects=subject)
    return output


def counterexamples(x, selected):
    def reject(fn, reason):
        try:
            fn()
        except ValueError as err:
            require(str(err) == reason, "wrong rejection")
            return reason
        raise ValueError("counterexample passed " + reason)

    quote = x.tables["0x63fa258"]
    integer = x.tables["0x63fa1f8"]
    fmt = x.tables["0x63fa318"]
    require(len({r["methods"][0] for r in (quote, integer, fmt)}) == 1, "shared empty drop")
    for row in (quote, integer, fmt):
        candidate = int(only(row["constructors"])["start"], 16)
        verify_positive(compare(x, candidate, x.compiler["main"]["types"]["quote"]["construct"]))
    same = defaultdict(list)
    for address, entry in x.tables.items():
        same[entry["tag"]].append([address, entry["methods"][0]])
    require(len(set(pair[1] for pair in same["string"])) == len(same["string"]) == 6 and
            len(set(pair[1] for pair in same["io"])) == len(same["io"]) == 6, "same type, several drops")
    failure = []
    for rec in (integer, fmt):
        failure.append(reject(lambda: check_identity(report_key(rec), report_key(quote)), "typed identity"))
    failure.append(reject(lambda: check_layout([8, 8], [56, 8]), "ErrorImpl layout"))
    failure.append(reject(lambda: check_table(bytes(48), [0]+[int(z, 16) for z in quote["methods"][1:]],
                                              x.fdes), "six RELATIVE method slots"))
    io = x.compiler["control"]["types"]["io"]
    changed = compare(x, 0x14CB850, io["methods"][0])
    require(changed["differences"] == [23, 58], "by-value specialized IO helper")
    failure.append(reject(lambda: verify_positive(changed), "compiler body"))
    payload = {}
    for label in ("main", "control"):
        model = x.compiler[label]["types"]["io"]
        require(len(model["payload"]) == len(model["exceptional_payload"]) == 2, "two IO payload calls")
        rows = [compare(x, 0x14C4D00, model[k][0]) for k in ("payload", "exceptional_payload")]
        require(all(model[k][0] == model[k][1] for k in ("payload", "exceptional_payload")), "same IO object")
        payload[label] = rows
    require([c["compiled"] for c in payload["main"]] == [207, 207] and
            [c["compiled"] for c in payload["control"]] == [206, 209], "IO depth")
    verify_positive(payload["control"][1])
    failure.append(reject(lambda: verify_positive(payload["main"][0]), "compiler body"))
    main = x.compiler["main"]
    keep = main["keep"]
    body = bytes.fromhex(keep["body"])
    require(len(keep["fields"]) == 11 and keep["fields"][5]["offset"] == 63 and
            "anyhow..Error" in keep["fields"][5]["symbol"] and
            body[60:72] == bytes.fromhex("488d050000000048894424c8") and
            body[-11:-6] == bytes.fromhex("48894424f8"), "coalesced report and other")
    # Six other drop functions load only RCX. The shared RAX is stored at offsets -56 and -8.
    require(all(body[i:i+3] == bytes.fromhex("488d0d") and body[i+7:i+11] == bytes.fromhex("48894c24")
                for i in range(72, 132, 12)), "retained RAX")
    thunks = [compare(x, a, main["held"][0]) for a in (0x38F5E80, 0x44E0800, 0x4E507A0)]
    for c in thunks:
        verify_positive(c)
    for item in selected.values():
        model = x.compiler[item["profile"]]["types"][item["tag"]]
        for key, info in (("constructor", model["construct"]), ("method_0", model["methods"][0])):
            c = item["subjects"][key]
            a = int(c["start"], 16)
            broken = deepcopy(info)
            raw = bytearray.fromhex(broken["body"])
            raw[0] ^= 1
            broken.update(body=raw.hex(), sha256=sha(raw))
            failure.append(reject(lambda: verify_positive(compare(x, a, broken)), "compiler body"))
            broken = deepcopy(info)
            broken["frame"]["sites"][0][2] += 1
            failure.append(reject(lambda: verify_positive(compare(x, a, broken)), "frame mismatch"))
            broken = deepcopy(info)
            broken["fields"][0]["addend"] -= 1
            failure.append(reject(lambda: compare(x, a, broken), "ET_REL comparison"))
    return dict(rejections=failure, shared_empty=sorted([x["tag"] for x in (quote, integer, fmt)]),
                same_type={k: same[k] for k in ("io", "string")}, control_io=changed,
                io_payload=payload, coalesced=thunks)
