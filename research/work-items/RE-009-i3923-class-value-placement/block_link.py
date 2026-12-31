"""Place the two Rust apply_block bodies using their peer and the prior call map."""
import ast
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
SRC = ITEMS / "RE-009-node115-apply-block"
PRIOR = ITEMS / "RE-009-i3923-apply-block-pair-115"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

LAYOUTS = ((0x5a04e40, 6072, 110), (0x5a06600, 6326, 116))
ROLES = {"9begin_any": "begin", "7run_any": "apply_actions", "7end_any": "end_block",
         "10commit_any": "post", "18run_maybe_blocking": "save_bad"}


def check(ok, what):
    if not ok:
        raise ValueError(what)


def digest(data):
    return sha256(data).hexdigest()


def inputs():
    models = json.loads((SRC / "records.json").read_bytes())["models"]
    raw = (SRC / "bodies.bin").read_bytes()
    cases = []
    for (start, size, count), model in zip(LAYOUTS, models, strict=True):
        off = model["source_offset"]
        body = raw[off:off+size]
        check(int(model["address"], 16) == start and int(model["end"], 16) == start+size
              and digest(body) == model["body_sha256"], "source extent")
        # Ignore all prior target addresses, slot values and referents.
        fields = [(r["offset"], r["kind"], r["addend"], r["symbol"]) for r in model["fields"]]
        end = 0
        for pos, kind, add, _ in fields:
            check(pos >= end and body[pos:pos+4] == bytes(4), "placeholder")
            check(kind in (2, 4, 9) and (add == -4 or (kind == 2 and add in (4, 20))), "relocation")
            end = pos+4
        check(len(fields) == count, "field count")
        cases.append((start, body, fields))
    extents = sorted((model["source_offset"], model["source_offset"] + size)
                       for (_, size, _), model in zip(LAYOUTS, models, strict=True))
    check(extents[0][0] == 0 and extents[0][1] == extents[1][0]
          and extents[1][1] == len(raw), "bodies partition")
    return cases


def anchors(image):
    # Read the existing independent role map as literals, without running that verifier.
    tree = ast.parse((PRIOR / "verify.py").read_text())
    values = {}
    for node in tree.body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id in ("PAIRS", "FIXED")):
            check(node.targets[0].id not in values, "duplicate role assignment")
            values[node.targets[0].id] = ast.literal_eval(node.value)
    check(set(values) == {"PAIRS", "FIXED"}, "role map")
    pairs = values["PAIRS"]
    common = {}
    for addr, label in values["FIXED"].items():
        if label in ("after_actions", "timing"):
            check(label not in common, "duplicate fixed label")
            common[label] = addr
    check(set(pairs) == set(ROLES.values()) and len(common) == 2, "role map")
    check(all(len(pair) == 2 and pair[0] != pair[1] for pair in pairs.values()), "role pair")
    shard = ROOT / "research/byte-windows/dep-rust-core-02.json"
    windows = json.loads(shard.read_bytes())["windows"]
    for label, ident in (("saved", "node115-abci-replay-root-drop-5a4f110"),
                         ("outcomes", "node115-w20-unattributed-b-5a3d400")):
        w, = [row for row in windows if row["id"] == ident]
        addr = w["start"]
        check(image.fdes[addr]["end"] == w["end"] and w["source"]["body_sha256"]
              == w["target_body_sha256"] == digest(image.body(addr, w["end"]-addr)), "drop anchor")
        common[label] = addr
    check(all(addr in image.fdes for pair in pairs.values() for addr in pair)
          and all(addr in image.fdes for addr in common.values()), "callee extent")
    return pairs, common


def predict(index, cases, peer_body, roles):
    pairs, common = roles
    start, body, fields = cases[index]
    other, peer_raw, peer_fields = cases[1-index]
    check(len(peer_body) == len(peer_raw), "peer extent")
    symbols = {}
    for pos, kind, add, name in peer_fields:
        key = kind, add, name
        disp, = struct.unpack_from("<i", peer_body, pos)
        dest = other + pos + disp - add
        check(symbols.setdefault(key, dest) == dest, "conflicting peer operands")
    result, rows = bytearray(body), []
    for pos, kind, add, name in fields:
        key = kind, add, name
        role = next((role for suffix, role in ROLES.items() if suffix + "17h" in name), None)
        if role:
            dest, basis = pairs[role][index], role
        elif key in symbols:
            dest, basis = symbols[key], "peer"
        elif "SpecFromIter" in name and "9from_iter" in name:
            dest, basis = common["after_actions"], "after_actions"
        elif "11record_part" in name:
            dest, basis = common["timing"], "timing"
        elif "drop_in_place" in name and "engine..Saved" in name:
            dest, basis = common["saved"], "saved"
        elif "drop_in_place" in name and "reply..Outcome" in name:
            dest, basis = common["outcomes"], "outcomes"
        else:
            raise ValueError("unresolved symbol " + name)
        if basis != "peer":
            check(kind == 4 and add == -4 and body[pos-1] == 0xe8, "direct role")
        struct.pack_into("<i", result, pos, dest + add - start - pos)
        rows.append(dict(offset=pos, basis=basis, symbol_address=hex(dest)))
    expected = Counter(peer=104, after_actions=1, **{role: 1 for role in pairs})
    if index:
        expected.update(timing=4, saved=1, outcomes=1)
    check(Counter(x["basis"] for x in rows) == expected, "role counts")
    return bytes(result), rows


def calculate(image):
    cases, roles = inputs(), anchors(image)
    data, records = bytearray(), []
    for i, (start, raw, _) in enumerate(cases):
        peer, other, _ = cases[1-i]
        check(image.fdes[start]["end"] == start + len(raw), "function extent")
        linked, log = predict(i, cases, image.body(peer, len(other)), roles)
        target = image.body(start, len(raw))
        check(linked == target, "apply_block placement")
        records.append(dict(start=start, source_sha256=digest(raw), linked_sha256=digest(linked),
                            offset=len(data), raw_before=sum(a == b for a, b in zip(raw, target)),
                            raw_after=len(linked), fields=log))
        data.extend(linked)
    return bytes(data), dict(target_sha256=uc.SHA256, records=records)


if __name__ == "__main__":
    linked, report = calculate(uc.load_target())
    check((HERE / "blocks.bin").read_bytes() == linked, "block output")
    check(json.loads((HERE / "blocks.json").read_bytes()) == report, "block report")
    print("Apply block: 11651 -> 12398/12398, 208 peer fields and 18 role bindings")
