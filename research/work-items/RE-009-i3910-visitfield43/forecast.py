"""Place all operands without opening any of the ten residual visitor bodies."""
import argparse
import json
import struct

from extract import EXTERNAL, HERE, ROWS, TARGET, dump, emit, frame, require, sha, u
from evidence import readers, scalar_methods, trace, writers
import view
from predict import ext, place

OTHER = (0x35c31a0, 0x430a160, 0x44e7560, 0x44f3030, 0x46f5490)
COMPILER = "ef1d0afc5065a6d69cd546032dbed3edf9b2835fa684b9454fd424c45bd11b5c"


def redacted(fill):
    prior = view.scope
    entries = prior()
    # Narrow the previous experiment's 41-body redaction to its ten residual
    # rows. In particular, all five visitors in this packet remain absent.
    view.scope = lambda: {a:entries[a] for a in (*ROWS.values(), *OTHER)}
    try:
        return view.Outside(fill)
    finally:
        view.scope = prior


def compiler():
    raw = (HERE / "compiler.json").read_bytes()
    require(sha(raw) == COMPILER, "compiler capture")
    return json.loads(raw)


def calibrate(v, models):
    assigned, detail = {}, {}
    for key, a in EXTERNAL.items():
        model = models[key]
        raw = bytes.fromhex(model["body"])
        target = v.code(a)
        fields = model["fields"]
        ranges = [(f["offset"], 4) for f in fields]
        exact_skeleton = u.same_code(raw, ranges, target)
        if key in ("misc", "staking"):
            # Stop before testing the output enum. The later traversal is
            # a negative result in both functions.
            def stop(code):
                return next(i.address-a for i in v.md.disasm(code, a)
                            if i.mnemonic == "cmp" and i.op_str == "rcx, qword ptr [rsi]")
            n = stop(raw)
            require(n == stop(target) and not exact_skeleton, "inlined loop boundary")
        else:
            n = len(raw)
            require(exact_skeleton and frame(v.e.frame(a)) == model["frame"],
                    "whole calibration layout "+key)
        users = ext(v, a)
        rels = [f for f in fields if f["kind"] == 2]
        require(len(users) == len(rels) and all(f["offset"]+4 <= n for f in rels),
                "descriptor sites "+key)
        for f, p in zip(rels, users, strict=True):
            tag, size, align = f["vtable"]
            require(v.desc[p][:2] == (size, align), "anchor width")
            require(assigned.setdefault(tag, p) == p, "inconsistent shared role")
        refs = []
        for f in fields:
            if f["kind"] == 2:
                refs.append(assigned[f["vtable"][0]])
            elif f["offset"] >= n:
                refs.append(None)
            else:
                j = f["offset"]
                dst = a+j+4+struct.unpack_from("<i", target, j)[0]
                require(dst in v.groups and "visitors5group" in f["callee"], "exterior arity")
                refs.append(dst)
        rebuilt = place(a, model, refs)
        require(rebuilt[:n] == target[:n], "exterior placement "+key)
        detail[key] = dict(address=a, bytes_checked=n, full_layout=exact_skeleton,
                           compiler_size=len(raw), actual_size=len(target),
                           native_sha256=sha(target), prefix_sha256=sha(rebuilt[:n]),
                           descriptors=users)
    return assigned, detail


def predict(fill):
    v = redacted(fill)
    for a in v.roots:
        try:
            v.code(a)
        except ValueError:
            continue
        raise ValueError("leaked holdout")
    models = compiler()["normal"]["models"]
    roles, anchors = calibrate(v, models)
    evidence = dict(exterior=anchors, readers=readers(v), writers=writers(v),
                    method_checks=scalar_methods(v, roles), routes=trace(v, roles))
    require(set(roles) == set(range(1, 45)), "missing role")
    evidence["roles"] = {k:dict(address=p, descriptor=v.desc[p]) for k,p in roles.items()}
    out = []
    for key, a in ROWS.items():
        model = models[key]
        old = v.models[a]
        require(old["body"] == model["body"] and old["frame"] == model["frame"],
                "historical compiler layout")
        helper, proof = v.group(a)
        refs = []
        for f, h in zip(model["fields"], old["fields"], strict=True):
            require(all(f[k] == h[k] for k in ("offset", "kind", "addend")), "compiler rel32")
            if f["kind"] == 2:
                tag, size, align = f["vtable"]
                p = roles[tag]
                require(v.desc[p][:2] == (size, align) == tuple(h["vtable"][1:]), "receiver width")
                refs.append(p)
            else:
                require("visitors5group" in f["callee"], "group symbol")
                refs.append(helper)
        raw = place(a, model, refs)
        out.append(dict(key=key, start=a, targets=refs, forecast=raw.hex(), sha256=sha(raw),
                        arity=proof))
    return dict(target=TARGET, compiler_sha256=COMPILER, evidence=evidence, rows=out,
                withheld=sorted(v.roots), read_count=len(v.reads),
                read_index_sha256=sha(dump(v.reads)))


def double():
    first = predict(0)
    require(first == predict(0xcc), "redaction sensitivity")
    return first


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    result = double()
    for k, e in result["evidence"]["exterior"].items():
        print("anchor", k, hex(e["address"]), e["bytes_checked"], "checked",
              "entire" if e["full_layout"] else "prefix", e["compiler_size"], e["actual_size"])
    for row in result["rows"]:
        print("proposal", row["key"], hex(row["start"]), *map(hex,row["targets"]), row["sha256"])
    emit("forecast.json", dump(result), args.save)
    print("PASS two fills, ten complete redactions, sealed", sha(dump(result)))
