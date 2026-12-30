"""RE-010 #3924: place the recording stream fold without its own linked body."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

SOURCE = ROOT / "research/work-items/RE-010-i3924-ad23-streamfold"
START, END = 0x5866cb0, 0x58672d6
ROLES = {
    "copy": "memcpy", "weight": "weight", "hash": "4hash17h", "find": "4find17h",
    "route": "5probe6router17h", "record": "record", "convert": "success_reply",
    "entry": "10or_default17h", "describe": "5probe8describe17h",
    "error_drop": "drop_in_place$LT$probe..ActionError", "rows_drop": "IntoIter$LT$probe..Row",
    "result_drop": "Result$LT$probe..Success", "cleanup": "16panic_in_cleanup",
    "action_drop": "drop_in_place$LT$probe..Action$GT$", "resume": "_Unwind_Resume",
}
SINGLE = {
    "record": ("assets-p02", "record an action ("),
    "describe": ("fp-action-wire", "Action error reply converter ("),
    "result_drop": ("fp-foundation", "row result drop (executed rows,"),
}


def _strict_object_pairs_217_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(ok, why):
    if not ok:
        raise ValueError(why)


def digest(raw):
    return sha256(raw).hexdigest()


def load():
    document = json.loads((SOURCE / "records.json").read_bytes())
    model, = document["records"]
    raw = bytes.fromhex((SOURCE / "rebuilt.hex").read_text())
    check(len(raw) == END-START and digest(raw) == model["source_body_sha256"], "source")
    fields = []
    end = 0
    for r in model["relocations"]:
        p, kind, add, symbol = (r[k] for k in ("offset", "kind", "addend", "symbol"))
        check(p >= end and raw[p:p+4] == bytes(4) and r["width"] == 4 and add == -4, "field")
        role, = [key for key, token in ROLES.items() if token in symbol]
        fields.append((p, kind, add, role))
        end = p + 4
    check(Counter(k for _, k, _, _ in fields) == {4: 13, 9: 11}, "field count")
    # Retain peer instruction positions only. Discard their raw encodings,
    # recorded destinations and the subject's target_va and role annotations.
    sites = {role: [(r["start"], r["callsite"]) for r in links]
             for role, links in document["external_witnesses"]["bindings"].items()}
    return raw, fields, sites


def read_other(image, start):
    end = image.fdes[start]["end"]
    check(end <= START or start >= END, "fold excluded")
    return image.body(start, end-start)


def anchor(image, role):
    shard, prefix = SINGLE[role]
    rows = json.loads((ROOT / "research/byte-windows" / (shard + ".json")).read_bytes())["windows"]
    choices = [w for w in rows if w["target"] == "node115" and w["label"].startswith(prefix)]
    selected = min(choices, key=lambda w: abs(w["start"]-START))
    addr = selected["start"]
    check(image.fdes[addr]["end"] == selected["end"] and digest(read_other(image, addr)) ==
          selected["target_body_sha256"] == selected["source"]["body_sha256"], "registered helper")
    return addr, [hex(w["start"]) for w in choices]


def resolve(image, sites):
    check(set(sites) == set(ROLES), "role set")
    result, checks = {}, {}
    for role, links in sites.items():
        check(len(links) == (1 if role in SINGLE else 2) and len(set(links)) == len(links), "site count")
        for start, pc in links:
            raw = read_other(image, start)
            p = pc-start
            check(0 <= p and p+5 <= len(raw), "peer boundary")
            if raw[p] == 0xe8:
                kind, width = 4, 5
            elif raw[p:p+2] == b"\xff\x15":
                kind, width = 9, 6
            else:
                check(role == "copy" and raw[p:p+3] in (b"\x48\x8b\x0d", b"\x48\x8b\x1d"), "RIP load")
                kind, width = 9, 7
            check(p+width <= len(raw), "peer operand")
            dest = pc+width+struct.unpack_from("<i", raw, p+width-4)[0]
            check(result.setdefault(role, (kind, dest)) == (kind, dest), "inconsistent peer")
        if role in SINGLE:
            addr, choices = anchor(image, role)
            check((kind == 9 and image.slots[dest] == hex(addr)) if role == "record"
                  else (kind == 4 and dest == addr), "single-site cross-check")
            checks[role] = dict(selected=hex(addr), candidates=choices)
    check(len(set(result.values())) == 15, "collapsed roles")
    return result, checks


def place(raw, fields, bindings):
    out = bytearray(raw)
    log = []
    for p, kind, add, role in fields:
        expected, dest = bindings[role]
        check(kind == expected, "operand kind")
        struct.pack_into("<i", out, p, dest + add - START - p)
        log.append(dict(offset=p, kind=kind, role=role, destination=hex(dest)))
    check({row["role"] for row in log} == set(ROLES), "unused role")
    return bytes(out), log


def predict(image):
    raw, fields, sites = load()
    bindings, checks = resolve(image, sites)
    linked, log = place(raw, fields, bindings)
    return linked, dict(start=START, end=END, peer_checks=checks, fields=log, source_sha256=digest(raw),
                        linked_sha256=digest(linked), raw_before=sum(a == b for a, b in zip(raw, linked)),
                        raw_after=len(linked), target_sha256=uc.SHA256)


def calculate(image):
    linked, report = predict(image)
    check(image.fdes[START]["end"] == END and image.body(START, END-START) == linked, "fold placement")
    return linked, report


if __name__ == "__main__":
    data, report = calculate(uc.load_target())
    check(data == (HERE / "linked.bin").read_bytes(), "linked output")
    check(report == json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_217_2304), "replay")
    print("Recording fold: 1496 -> 1574 raw-equal bytes, 24 peer placements")
