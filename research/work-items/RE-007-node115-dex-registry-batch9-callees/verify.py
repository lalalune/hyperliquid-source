#!/usr/bin/env python3
"""Callee correspondence of the one-body copy groups of RE-007-node115-dex-registry-identity-batch-9 (review finding dex9-4).

For every symbol credited to more than one window from one compiled body, compare the direct call/jmp target
at each call-site offset of each copy with the first copy target:
  same          identical target
  shape-equal   same length and same bytes with rip-relative and rel32 fields zeroed
  label-equal   both targets are registered windows of one component with the same label text (address removed)
  differs       anything else (listed with both targets and their lengths)
  path-equal    both registered labels end in the same mangled path once the 17h<hash>E suffix is removed
                (legacy mangling drops type arguments: same generic function, instance not proven)
  site-missing  the copy has no call at that offset

verify.py            derive again and compare with callees.json
verify.py --write    replace callees.json
"""
import importlib.util, json, re, sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "dexreg_scope_split", HERE.parent / "RE-007-node115-dex-registry-scope-split/verify.py")
SP = importlib.util.module_from_spec(_spec)
_argv, sys.argv = sys.argv, ["verify.py"]
_spec.loader.exec_module(SP)
sys.argv = _argv
L = SP.L
CENSUS = HERE.parent / "RE-007-node115-dex-registry-identity-batch-9/census.json"
ADDR = re.compile(r"\s*\(0x[0-9a-f]+\)|0x[0-9a-f]+")
HASH = re.compile(r"17h[0-9a-f]{16}E")


def sites(a):
    out = {}
    for i in L.CS.disasm(SP.body(a), a):
        if i.mnemonic in ("call", "jmp") and i.operands[0].type == L.x86.X86_OP_IMM:
            d = i.operands[0].imm
            if not (a <= d < L.END[a]):
                out[i.address - a] = d
    return out


def label(w):
    return w["component"], ADDR.sub("", w.get("label") or "")


def derive():
    reg = {w["start"]: w for w in L.byte_progress.load_registry(L.ROOT)["windows"] if w["target"] == "node115"}
    masked = {}

    def m(a):
        if a not in masked:
            masked[a] = SP.masked(a)
        return masked[a]

    def kind(t0, t1):
        if t0 == t1:
            return "same"
        if t1 is None or t0 is None:
            return "site-missing"
        if t0 == t1:
            return "same"
        if t0 in L.END and t1 in L.END and L.END[t0] - t0 == L.END[t1] - t1 and m(t0) == m(t1):
            return "shape-equal"
        if t0 in reg and t1 in reg and label(reg[t0]) == label(reg[t1]) and label(reg[t0])[1]:
            return "label-equal"
        if t0 in reg and t1 in reg and HASH.search(label(reg[t0])[1]) and (
                HASH.sub("", label(reg[t0])[1]).split()[-1] == HASH.sub("", label(reg[t1])[1]).split()[-1]):
            return "path-equal"
        return "differs"

    census = json.loads(CENSUS.read_text(encoding="utf-8"))
    groups = defaultdict(list)
    for w in census["windows"]:
        groups[w["symbol"]].append(w)
    out, totals = [], defaultdict(int)
    for sym, ws in sorted(groups.items(), key=lambda kv: kv[1][0]["start"]):
        if len(ws) < 2:
            continue
        per = [sites(w["start"]) for w in ws]
        offs = sorted(set().union(*per))
        copies = []
        for w, p in zip(ws, per):
            ks = defaultdict(int)
            diffs = []
            for o in offs:
                t0, t1 = per[0].get(o), p.get(o)
                k = kind(t0, t1)
                ks[k] += 1
                if k in ("path-equal", "differs", "site-missing"):
                    diffs.append(dict(offset=o, first=t0, copy=t1,
                                      first_len=(L.END[t0] - t0) if t0 in L.END else None,
                                      copy_len=(L.END[t1] - t1) if t1 in L.END else None, kind=k,
                                      first_label=reg[t0].get("label") if t0 in reg else None,
                                      copy_label=reg[t1].get("label") if t1 in reg else None))
            for k, v in ks.items():
                totals[k] += v
            copies.append(dict(start=w["start"], component=w["component"], dependency=w.get("dependency"),
                               kinds=dict(sorted(ks.items())), diffs=diffs))
        out.append(dict(symbol=sym, sites=len(offs), copies=copies))
    agree = sum(all(not c["diffs"] for c in g["copies"]) for g in out)
    dex = [c for g in out for c in g["copies"] if c["component"] == "dex-registry" and not c["dependency"]]
    summary = dict(groups=len(out), windows=sum(len(g["copies"]) for g in out), groups_all_sites_agree=agree,
                   site_kinds=dict(sorted(totals.items())),
                   dex_registry_first_party_copies=len(dex),
                   dex_registry_first_party_copies_with_diffs=sum(bool(c["diffs"]) for c in dex),
                   dex_registry_first_party_copies_with_differs=sum(
                       any(d["kind"] != "path-equal" for d in c["diffs"]) for c in dex))
    return dict(target_sha256=L.SHA, summary=summary, groups=out)


def profile(a):
    """Immediate set and direct callee sizes of one function (for the deserialize_enum pair)."""
    imms, calls = set(), []
    for i in L.CS.disasm(SP.body(a), a):
        branch = i.mnemonic in ("call", "jmp") or i.mnemonic.startswith("j")
        for o in i.operands:
            if o.type == L.x86.X86_OP_IMM and not branch:
                imms.add(o.imm)
        if i.mnemonic in ("call", "jmp") and i.operands[0].type == L.x86.X86_OP_IMM:
            t = i.operands[0].imm
            if not (a <= t < L.END[a]) and t in L.END:
                calls.append(L.END[t] - t)
    return sorted(imms), sorted(calls)


LABEL_KINDS = ("label-equal", "path-equal", "differs")


def stable(doc):
    """The binary facts only: label text and the label-based kinds are folded, since others relabel windows."""
    out = []
    for g in doc["groups"]:
        for c in g["copies"]:
            ks = dict(c["kinds"])
            ks["not-shape-equal"] = sum(ks.pop(k, 0) for k in LABEL_KINDS)
            diffs = sorted((d["offset"], d["first"], d["copy"]) for d in c["diffs"] if d["kind"] == "site-missing")
            out.append((g["symbol"], g["sites"], c["start"], c["component"], c["dependency"],
                        sorted(ks.items()), diffs))
    return out


def main():
    doc = derive()
    for k, v in doc["summary"].items():
        print(k, v)
    for g in doc["groups"]:
        for c in g["copies"]:
            for d in c["diffs"]:
                print(hex(c["start"]), c["component"], g["symbol"][:70], "+" + str(d["offset"]), d["kind"],
                      "first", d["first"] and hex(d["first"]), d["first_len"],
                      "copy", d["copy"] and hex(d["copy"]), d["copy_len"])
    for a in (0x189f500, 0x30273d0):
        ins = [i for i in L.CS.disasm(SP.body(a), a) if i.address - a == 0x19]
        print("drop", hex(a), L.END[a] - a, "+0x19", ins[0].mnemonic, ins[0].op_str)
    for a in (0x17b9710, 0x2f36ce0):
        imms, calls = profile(a)
        print("profile", hex(a), L.END[a] - a, "imms", imms, "callee sizes", calls)
    path = HERE / "callees.json"
    text = json.dumps(doc, indent=1) + "\n"
    if "--write" in sys.argv:
        path.write_text(text, encoding="utf-8")
        print("wrote callees.json")
        return 0
    old = json.loads(path.read_text(encoding="utf-8"))
    if stable(old) != stable(json.loads(text)):
        print("FAIL: callees.json differs from the derivation in binary facts")
        return 1
    if old != json.loads(text):
        print("note: registry labels or label-based kinds changed since pinning (not a failure)")
    print("PASS: callees.json reproduces")
    return 0


if __name__ == "__main__":
    sys.exit(main())
