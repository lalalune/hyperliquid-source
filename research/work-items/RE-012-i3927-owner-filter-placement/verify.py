"""RE-012 #3927. Place the owner filter and enumerate the map search copies."""
import argparse
import ast
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
SOURCE = ITEMS / "RE-012-i3927-node-runtime-1226-peers"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

START, END = 0x561b550, 0x561b84f


def check(ok, message):
    if not ok:
        raise ValueError(message)


def digest(body):
    return sha256(body).hexdigest()


def inputs():
    model, = [m for m in json.loads((SOURCE / "records.json").read_bytes())["models"]
              if m["address"] == hex(START)]
    pos = model["source_offset"]
    bodies = (SOURCE / "bodies.bin").read_bytes()
    check(type(pos) is int and 0 <= pos <= len(bodies) - (END-START), "compiler slice offset")
    body = bodies[pos:pos+END-START]
    check(model["end"] == hex(END) and digest(body) == model["body_sha256"], "compiler slice")
    # Do not import target addresses or slots from the old comparison.
    fields = [{k: f[k] for k in ("offset", "kind", "addend", "symbol")} for f in model["fields"]]
    return body, fields, json.loads((HERE / "search.json").read_bytes())


def rebuild():
    spec = importlib.util.spec_from_file_location("peers_1226", SOURCE / "verify.py")
    peers = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(peers)
    (ROOT / "work").mkdir(exist_ok=True)
    body, fields, search = inputs()
    for run in range(2):
        objects = peers.build(("votes", run))
        outer, = [f for name, rows in objects.items() if "8call_mut17h" in name
                  for f in rows if len(f["body"]) == END-START]
        inner, = objects[search["symbol"]]
        check(outer["body"] == body and outer["rel"] == fields, "filter rebuild")
        check(inner["body"].hex() == search["body"] and inner["rel"] == search["fields"], "search rebuild")


def memcmp_slot(image):
    syms = list(image._symtab(".dynsym", ".dynstr"))
    sec = image.secs[".rela.dyn"]
    raw = image.data[sec["offset"]:sec["offset"]+sec["size"]]
    slot, = [at for at, info, add in struct.iter_unpack("<QQq", raw)
             if info & 0xffffffff == 6 and add == 0 and syms[info >> 32][0] == "memcmp"]
    return slot


def place(base, body, fields, destinations):
    out = bytearray(body)
    end = 0
    for field, dest in zip(fields, destinations, strict=True):
        p = field["offset"]
        check(type(p) is int and type(field["kind"]) is int and field["kind"] in (4, 9)
              and type(field["addend"]) is int and field["addend"] == -4
              and p >= end and body[p:p+4] == bytes(4), "placeholder")
        value = dest - (base+p+4) if type(dest) is int else None
        check(value is not None and -2**31 <= value < 2**31, "destination")
        struct.pack_into("<i", out, p, value)
        end = p+4
    return bytes(out)


def matching_searches(image, search, slot):
    check(isinstance(search["body"], str) and re.fullmatch(r"[0-9a-f]+", search["body"]) and len(search["body"]) % 2 == 0, "map search body")
    body = bytes.fromhex(search["body"])
    fields = search["fields"]
    check(len(body) == 492 and len(fields) == 5 and
          all(f["kind"] == 9 and f["symbol"] == "memcmp" for f in fields), "map search")
    return [a for a, frame in sorted(image.fdes.items()) if frame["end"] - a == len(body)
            and image.body(a, len(body)) == place(a, body, fields, [slot]*5)]


def search_binding():
    # Read just the previously measured call edge. The helper body alone is ambiguous.
    tree = ast.parse((ITEMS / "RE-012-node115-gossip-map-quorum/evidence.py").read_text())
    calls, = [node.value for node in tree.body if isinstance(node, ast.Assign)
              and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "CALLS"]
    edge, = [v.value for k, v in zip(calls.keys, calls.values, strict=True)
             if isinstance(k, ast.Constant) and k.value == START+279 and isinstance(v, ast.Constant)]
    return edge


def registered(image, shard, name, nearest=False):
    rows = json.loads((ROOT / "research/byte-windows" / shard).read_bytes())["windows"]
    matches = [w for w in rows if w["target"] == "node115" and name in w["label"]]
    if nearest:
        check(matches, "registered row")
        row = min(matches, key=lambda w: abs(w["start"]-START))
        check(sum(abs(w["start"]-START) == abs(row["start"]-START) for w in matches) == 1,
              "ambiguous nearest registered row")
    else:
        row, = matches
    addr = row["start"]
    check(image.fdes[addr]["end"] == row["end"] and row["target_body_sha256"]
          == row["source"]["body_sha256"] == digest(image.body(addr, row["end"]-addr)), "registered body")
    return addr


def resolve(image, fields, search):
    roles = [(100, 9, "memcmp"), (280, 4, search["symbol"]), (553, 4, "10rmp_blake317h"),
             (570, 9, "9Signature7recover17h"), (717, 4, "drop_in_place$LT$base..error..Error$GT$")]
    check(len(fields) == len(roles) and all((f["offset"], f["kind"]) == (pos, kind)
          and symbol in f["symbol"] for f, (pos, kind, symbol) in zip(fields, roles)), "filter roles")
    slot = memcmp_slot(image)
    matches = matching_searches(image, search, slot)
    selected = search_binding()
    check(len(matches) == 8 and selected in matches, "map search alias")
    # The first vote scan in the enclosing quorum gate formats the same message.
    call = image.body(0x5647226, 5)
    check(call[0] == 0xe8, "gate peer")
    message = 0x5647226 + 5 + struct.unpack_from("<i", call, 1)[0]
    check(message in image.fdes, "message boundary")
    opaque = registered(image, "fp-action-wire.json", "compact signature recovery")
    indirect, = [s for s, v in image.slots.items() if v == hex(opaque)]
    drop = registered(image, "exact-copies.json", "node115-i3925-error-drop-42320d0", nearest=True)
    return [slot, selected, message, indirect, drop], matches


def calculate(image):
    raw, fields, search = inputs()
    check(image.fdes[START]["end"] == END, "target boundary")
    destinations, matches = resolve(image, fields, search)
    linked = place(START, raw, fields, destinations)
    target = image.body(START, END-START)
    check(linked == target, "filter bytes")
    return linked, dict(target_sha256=uc.SHA256, start=START, end=END, source_sha256=digest(raw),
                        linked_sha256=digest(linked), raw_before=sum(x == y for x, y in zip(raw, target)),
                        raw_after=len(linked), destinations=[hex(x) for x in destinations],
                        search_matches=[hex(x) for x in matches])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    if parser.parse_args().rebuild:
        rebuild()
    data, result = calculate(uc.load_target())
    check(data == (HERE / "linked.bin").read_bytes(), "linked output")
    check(result == json.loads((HERE / "records.json").read_bytes()), "report")
    print("Owner filter: 751 -> 767/767, 5 fields, 8 matching search helpers")
