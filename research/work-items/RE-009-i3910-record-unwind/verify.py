"""RE-009 #3910. Hold out the snapshot cleanup copy and forty complete unwind streams."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.with_name("RE-009-i3910-db-markers")))
from image import Image, SHA
from objects import i32, one, require

SNAP = HERE.with_name("RE-009-i3910-snapshot-placement")
WAVE = HERE.with_name("RE-012-i3927-node-runtime-first-party-logic-wave8")
ORIGIN, RECORD, SECOND = 0x2C98F10, 0x230AF10, 0x5B1E430
SITES = {0x2778E10: (0x3E, 0x6B), 0x2829D50: (0x40, 0x8F)}
HIDDEN = 0x277FC00
NODE = ROOT / "artifacts/node/115/hl-node"
WITNESSES = {
    0x635DE30: "714fc5cdd28a2587427c9dac8a25685ec09695a3a21bc9af0eb09b29ae503f61",
    0x1680CAB: "7604c0d4f26a7d70e59c5dcb8a39928bfd7207a5d4439d91d8fb1e50be9846e7",
    0x5CAD7B0: "fc2600274388c9ee5a7c1aec72fae9aebbb6dffb18ee91059e8b3679ec92d677",
}


def _strict_object_pairs_215_2204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(b):
    return sha256(b).hexdigest()


def sources():
    sections = json.loads((HERE / "sections.json").read_bytes())
    record = sections["record"]
    raw, fields = bytes.fromhex(record["code"]), record["fields"]
    require(len(fields) == 11 and [p for p, _, _, k in fields if k == "record"] == [97, 209],
            "compiler call set")
    # Wave 8's bodies.bin is a linked test executable excerpt even though
    # the ledger calls this slice unlinked. Check it only outside real fields.
    wave = json.loads((WAVE / "records.json").read_bytes())
    blob = (WAVE / "bodies.bin").read_bytes()
    require(sha(blob) == "a20fe2851d143b3f90258790a5c5a465410e190b639e0719da93a3ee7243dc4e",
            "wave 8 slices")
    row = one(r for r in wave["records"] if r["start"] == ORIGIN)
    a = row["unlinked_offset"]
    peer = bytearray(blob[a:a + row["size"]])
    require(row["slot_key"] == "drop_str2_vec168_str" and len(peer) == len(raw) == 297
            and sha(peer) == row["unlinked_body_sha256"], "independent cleanup template")
    for p, kind, add, role in fields:
        require(not i32(raw, p) and add == -4
                and kind == (4 if role in {"_Unwind_Resume", "record"} else 9),
                "compiler relocation")
        peer[p:p + 4] = bytes(4)
    require(peer == raw, "compiler probes differ outside fields")
    snap = json.loads((SNAP / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_215_2204)
    frames = {}
    for pc, binding in snap["bodies"].items():
        model = sections[binding["model"]]
        require(model["size"] == binding["size"], "compiler function class")
        frames[int(pc, 16)] = (bytes.fromhex(model["fde"]), bytes.fromhex(model["table"]))
    require(len(frames) == 39 and frames[RECORD] == frames[SECOND], "duplicate record class")
    frames[HIDDEN] = frames[RECORD]
    cies = sorted({bytes.fromhex(v["cie"]) for v in sections.values()})
    return raw, fields, frames, cies


def outside(image, raw, fields, frames, cies):
    for pc, h in WITNESSES.items():
        require(sha(image.text(pc)) == h, "witness " + hex(pc))
    start = one({image.ref(pc, off) for pc, sites in SITES.items() for off in sites})
    require(start == HIDDEN, "incoming guard and iterator sites")
    # Check the class of the disjoint extent before borrowing either role.
    peer = image.text(ORIGIN)
    fixed = bytearray(peer)
    for p, _, _, _ in fields:
        fixed[p:p+4] = bytes(4)
    require(fixed == raw, "disjoint unplaced cleanup shape")
    dest = one({image.ref(ORIGIN, p - 1) for p, _, _, role in fields if role == "record"})
    require(dest == RECORD, "recursive child")
    roles = {"record": dest, "_rjem_sdallocx": image.got(0x635DE30),
             "panic_in_cleanup": image.got(0x1680CAB), "_Unwind_Resume": image.resume()}
    # Independent CIE examples and the personality slot, outside the forty FDEs.
    cie_for = {}
    for key, pc in [(True, 0x1692FF0), (False, 0x1697060)]:
        address, data = image.fde(pc)
        cie = address + 4 - i32(data, 4)
        obj = bytearray(one(c for c in cies if (b"zPLR" in c) == key))
        if key:
            slot = one(k for k, v in image.dyn.items() if v == 0x5CAD7B0)
            struct.pack_into("<i", obj, 19, slot - cie - 19)
        require(obj == image.read(cie, len(obj), ".eh_frame"), "personality or CIE")
        cie_for[key] = cie
    # .eh_frame_hdr supplies positions alone. Never look through a measured FDE.
    ordered = sorted((addr, pc) for pc, addr in image.index.items())
    heads = {pc: image.index[pc] for pc in frames}
    require(len(set(heads.values())) == len(frames), "unwind start collision")
    anchors = {}
    it = iter(ordered)
    waiting = []
    for addr, pc in it:
        if pc in frames:
            if frames[pc][1]:
                waiting.append(pc)
            continue
        if not waiting:
            continue
        _, other = image.fde(pc)
        if addr + 4 - i32(other, 4) != cie_for[True]:
            continue
        require(other[16] == 4, "next table reference")
        anchor = addr + 17 + i32(other, 17)
        anchors[waiting[-1]] = (pc, anchor)
        waiting.clear()
    require(not waiting, "no following table anchor")
    return roles, heads, cie_for, anchors


def place_code(pc, raw, fields, roles):
    placed = bytearray(raw)
    for p, _, addend, role in fields:
        struct.pack_into("<i", placed, p, roles[role] + addend - pc - p)
    return bytes(placed)


def place_unwind(frames, heads, cies, anchors):
    # Only compiler bytes, independent header entries and disjoint data are accessible.
    cursor = None
    rows = []
    for pc, fde in sorted(heads.items(), key=lambda pair: pair[1], reverse=True):
        template, table = frames[pc]
        body = bytearray(template)
        require(i32(body, 0) + 4 == len(body) and not i32(body, 8)
                and body[16] == (4 if table else 0), "unplaced frame")
        struct.pack_into("<ii", body, 4, fde + 4 - cies[bool(table)], pc - fde - 8)
        if table:
            if pc in anchors:
                cursor = anchors[pc][1]
            require(cursor is not None and not i32(body, 17), "LSDA field")
            cursor -= len(table)
            struct.pack_into("<i", body, 17, cursor - fde - 17)
            rows.append((pc, cursor, ".gcc_except_table", table))
        rows.append((pc, fde, ".eh_frame", bytes(body)))
    return sorted(rows)


def check(write):
    raw, fields, frames, cies = sources()
    with NODE.open("rb") as f:
        image = Image(f)
    # The DB extractor already masks nine unrelated functions. Mask our copy
    # and the forty unwind records too, before any disassembly or FDE lookup.
    original_frames = image.parts[".eh_frame"]
    target = {}
    for section, addresses in [
        (".text", [(HIDDEN, len(raw))]),
        (".eh_frame", [(image.index[pc], len(fde)) for pc, (fde, _) in frames.items()]),
    ]:
        start, data = image.parts[section]
        clean = bytearray(data)
        for addr, n in addresses:
            target[addr] = image.read(addr, n, section)
            clean[addr-start:addr-start+n] = bytes(n)
        image.parts[section] = start, bytes(clean)
    exceptions = image.parts.pop(".gcc_except_table")
    roles, heads, cie_for, anchors = outside(image, raw, fields, frames, cies)
    code = place_code(HIDDEN, raw, fields, roles)
    predictions = place_unwind(frames, heads, cie_for, anchors)
    require(len(predictions) == 78, "forty frames and thirty-eight tables")
    # Release held-out bytes for comparison only.
    image.parts[".gcc_except_table"] = exceptions
    image.parts[".eh_frame"] = original_frames
    actual = target[HIDDEN]
    require(code == actual, "record cleanup")
    # The independently typed 208/200-byte vectors on both sides of this
    # caller class bind the same child at every one of their eight call sites.
    for pc in [0x2774B90, 0x2775200]:
        for site in [79, 143, 254, 350, 495, 572, 715, 859]:
            require(image.ref(pc, site) == roles["record"], "sibling cleanup call")
    for bad in [SECOND, HIDDEN]:
        wrong = place_code(HIDDEN, raw, fields, dict(roles, record=bad))
        require(wrong[97:101] != actual[97:101] and wrong[209:213] != actual[209:213],
                "alternate recursion must fail both calls")
    for index, (p, _, _, _) in enumerate(fields):
        wrong = bytearray(code)
        wrong[p:p+4] = raw[p:p+4]
        require(wrong != actual, "omitted field " + str(index))
    records, out = [], bytearray()
    for pc, addr, section, expect in [(HIDDEN, HIDDEN, ".text", code)] + predictions:
        if section == ".gcc_except_table":
            observed = image.read(addr, len(expect), section)
        else:
            observed = target[addr]
        require(expect == observed, "comparison " + hex(addr))
        if section == ".eh_frame":
            require(i32(observed, 12) == (len(raw) if pc == HIDDEN else i32(frames[pc][0], 12)),
                    "FDE body extent")
        for i in range(len(expect)):
            changed = bytearray(expect)
            changed[i] ^= 1
            require(changed != observed, "mutation " + hex(addr + i))
        records.append(dict(owner=pc, address=addr, section=section, size=len(expect),
                            source_offset=len(out), sha256=sha(expect)))
        out += expect
    equal = sum(x == y for x, y in zip(raw, actual, strict=True))
    report = dict(target_sha256=SHA, source_sha256=sha(raw), unlinked_equal=equal, fields=fields,
                  roles=roles, callers=image.edges, anchors=anchors, records=records)
    for name, expected in [("records.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()),
                           ("placed.bin", out)]:
        if write:
            (HERE / name).write_bytes(expected)
        require(expected == (HERE / name).read_bytes(), "stale " + name)
    print("node #115", SHA)
    print(hex(HIDDEN), "unlinked equal", equal, "placed equal", len(code), "fields", len(fields))
    print("Alternate upper child and self rejected. All omissions and", len(out), "byte changes rejected.")
    for section in [".text", ".eh_frame", ".gcc_except_table"]:
        lst = [r for r in records if r["section"] == section]
        print(section, len(lst), sum(r["size"] for r in lst))
    print("PASS", sha(out))


if __name__ == "__main__":
    parser = ArgumentParser()
    parser.add_argument("--write", action="store_true")
    check(parser.parse_args().write)
