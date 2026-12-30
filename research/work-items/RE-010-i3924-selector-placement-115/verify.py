"""RE-010 #3924: predict the group selector's operands from another ordered-set selector."""
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

ITEMS = ROOT / "research/work-items"
SOURCE = ITEMS / "RE-010-i3924-ad23-liquidgroup-selectors"
PEER = ITEMS / "RE-010-node115-net-child-vault-groups"
START, END = 0x262bc00, 0x262c27b
OTHER = 0x25e3c50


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


def digest(data):
    return sha256(data).hexdigest()


def inputs(raw, refs):
    """Keep only compiler field metadata, dropping prior targets and role bindings."""
    fields = []
    end = 0
    for r in refs:
        p, k, a = r["offset"], r["kind"], r["addend"]
        check(p >= end and k in (2, 4, 9) and a == -4 and raw[p:p+4] == bytes(4), "compiler field")
        fields.append((p, k, a, r["symbol"]))
        end = p+4
    return fields


def load():
    rec, = json.loads((SOURCE / "records.json").read_bytes())["records"]
    raw = bytes.fromhex((SOURCE / "rebuilt.hex").read_text())
    check(len(raw) == END-START and digest(raw) == rec["source_body_sha256"], "source")
    fields = inputs(raw, rec["relocations"])
    check(len(fields) == 11, "field count")
    # Identify the iterator by the exact compiler symbol, never by a linked VA.
    iterator, = [n for _, k, _, n in fields if k == 4 and "4next17h" in n]
    model, = [h for h in rec["direct_helpers"].values() if h["symbol"] == iterator]
    body = bytes.fromhex(model["raw_hex"])
    check(len(body) == 538 and digest(body) == model["sha256"], "iterator object")
    return raw, fields, body, inputs(body, model["fields"])


def destination(raw, start, offset, addend):
    return start + offset + struct.unpack_from("<i", raw, offset)[0] - addend


def peer_bindings(image):
    row, = json.loads((PEER / "census.json").read_bytes())["records"]
    check(row["start"] == OTHER and image.fdes[OTHER]["end"] == row["end"], "peer FDE")
    data = image.body(OTHER, row["end"]-OTHER)
    check(digest(data) == row["target_body_sha256"], "peer bytes")
    obj = bytes.fromhex(row["source_hex"])
    check(len(obj) == len(data) and digest(obj) == row["source_body_sha256"], "peer object")
    result = {}
    for p, k, a, name in inputs(obj, row["relocations"]):
        addr = destination(data, OTHER, p, a)
        check(result.setdefault((k, name), addr) == addr, "repeated peer symbol")
    check(len(result) == 7, "peer roles")
    return result


def choose_iterator(image, body, refs, location_name, bindings):
    mask = {p+i for p, _, _, _ in refs for i in range(4)}
    matches, qualified = [], []
    shared, = [r for r in refs if r[1] == 2 and r[3] == location_name]
    for start, fde in image.fdes.items():
        if fde["end"]-start != len(body) or not (fde["end"] <= START or start >= END):
            continue
        data = image.body(start, len(body))
        if any(a != b and i not in mask for i, (a, b) in enumerate(zip(data, body))):
            continue
        matches.append(start)
        p, _, add, _ = shared
        if destination(data, start, p, add) != bindings[2, "Location"]:
            continue
        check(all(destination(data, start, p, a) == bindings[k, n] for p, k, a, n in refs if k == 9),
              "iterator unwrap slots")
        qualified.append(start)
    check(len(qualified) == 1, "iterator ambiguity")
    return qualified[0], sorted(matches)


def predict(image, data, bindings):
    raw, fields, body, refs = data
    literal, = [s for _, k, _, s in fields if k == 2]
    chosen, matches = choose_iterator(image, body, refs, literal, bindings)
    out = bytearray(raw)
    log, used = [], set()
    for p, k, add, name in fields:
        key = re.sub(r"17h[0-9a-f]{16}E$", "", name)
        if k == 4 and "4next17h" in name:
            addr, source = chosen, "iterator"
        else:
            if k == 2 and name == literal:
                key = "Location"
            if k == 9 and "resolve13asset_" in name:
                key = "resolve"
            check((k, key) in bindings, "peer symbol")
            addr, source = bindings[k, key], "peer"
            used.add((k, key))
        struct.pack_into("<i", out, p, addr + add - (START+p))
        log.append(dict(offset=p, kind=k, destination=hex(addr), source=source))
    check(used == set(bindings) and len(log) == 11, "peer coverage")
    return bytes(out), dict(fields=log, iterator_matches=[hex(x) for x in matches], iterator=hex(chosen))


def calculate(image):
    obj = load()
    linked, audit = predict(image, obj, peer_bindings(image))
    check(image.fdes[START]["end"] == END, "selector extent")
    target = image.body(START, END-START)
    check(linked == target, "placement")
    audit.update(target_sha256=uc.SHA256, start=START, end=END, peer=OTHER,
                 source_sha256=digest(obj[0]), linked_sha256=digest(linked),
                 raw_before=sum(a == b for a, b in zip(obj[0], linked)), raw_after=len(linked))
    return linked, audit


if __name__ == "__main__":
    linked, audit = calculate(uc.load_target())
    check(linked == (HERE / "linked.bin").read_bytes(), "stored placement")
    check(audit == json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_217_2304), "stored evidence")
    print("RE-010 selector: 1617 -> 1659 raw-equal bytes; 10 peer fields, one shared-location iterator")
