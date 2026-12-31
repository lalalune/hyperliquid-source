"""Transport #3911: target-assisted placement of the published omitted windows."""
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import csv
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

SCOPE = ROOT / "research/work-items/RE-001-node115-identity-gate-scopes/missing.tsv"
GOT = {
    0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
    0x64df4c0: 0x1680cab, 0x64df520: 0x1681da0, 0x64df640: 0x141ca00,
    0x64df6c8: 0x1689420, 0x64e5f90: 0x43bbb80, 0x64e5f98: 0x43bc0c0,
    0x64e6130: 0x5962cb0,
}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return sha256(raw).hexdigest()


def read(image, section, start, length):
    check(length > 0, "read length")
    at = image._offset(section, start)
    image._offset(section, start + length - 1)
    raw = image.data[at:at+length]
    check(len(raw) == length, "short read")
    return raw


def anchors(image, direct):
    permitted = {}

    def permit(addr, kind):
        check(addr not in permitted, "duplicate permitted destination")
        permitted[addr] = kind

    by_path = defaultdict(dict)
    for addr, (ident, path) in direct.items():
        check(ident not in by_path[path], "duplicate callee identity")
        by_path[path][ident] = int(addr, 16)
    for path, desired in by_path.items():
        seen = set()
        for w in json.loads((ROOT / path).read_bytes())["windows"]:
            start = desired.get(w["id"])
            if start is None:
                continue
            check(w["id"] not in seen, "duplicate callee window")
            seen.add(w["id"])
            check(start == w["start"] and image.fdes[start]["end"] == w["end"], "callee extent")
            check(digest(image.body(start, w["end"]-start)) == w["target_body_sha256"], "callee body")
            permit(start, 2 if start == 0x4785e10 else 4)
    check(len(permitted) == len(direct), "callee inventory")
    for slot, addr in GOT.items():
        image._offset(".got", slot)
        check(image.slots[slot] == hex(addr) and addr in image.fdes, "relative GOT slot")
        permit(slot, 9)

    plt = 0x63f0a50
    first = read(image, ".plt", plt, 6)
    check(first[:2] == b"\xff\x25", "PLT stub")
    slot = plt + 6 + struct.unpack_from("<i", first, 2)[0]
    rel = image.secs[".rela.plt"]
    entries = struct.iter_unpack("<QQq", image.data[rel["offset"]:rel["offset"]+rel["size"]])
    info, = [i for p, i, a in entries if p == slot and not a]
    symbols = list(image._symtab(".dynsym", ".dynstr"))
    check(info & 0xffffffff == 7 and symbols[info >> 32][0] == "_Unwind_Resume", "unwind import")
    permit(plt, 4)

    def literal(addr, data):
        check(read(image, ".rodata", addr, len(data)) == data, "text")
        permit(addr, 2)

    def descriptor(addr, text):
        dest = int(image.slots[addr], 16)
        length, = struct.unpack("<Q", read(image, ".data.rel.ro", addr+8, 8))
        check(length == len(text) and read(image, ".rodata", dest, len(text)) == text, "string descriptor")
        permit(addr, 2)
        return dest

    for name, ip, table, error in ((0x5f430e, 0x5f3ede, 0x6437308, 0x641ccb0),
                                   (0x7c95c3, 0x7c821b, 0x6483b68, 0x64622f0),
                                   (0x93a9f1, 0x93a200, 0x64b7cb8, 0x6497718)):
        literal(name, b"NodeIp")
        literal(ip, b"Ip")
        check(descriptor(table, b"Ip") == ip, "variant pointer")
        descriptor(error, b"failed to fill whole buffer")
    for location in (0x642c1e0, 0x6481ff8):
        path = int(image.slots[location], 16)
        length, line, column = struct.unpack("<QII", read(image, ".data.rel.ro", location+8, 16))
        check((length, line, column) == (61, 525, 17) and
              read(image, ".rodata", path, length).endswith(b"/rmp-serde/src/encode.rs"), "encoder location")
        permit(location, 2)
    literal(0x44a7ff, b"\x0finvalid length \xc0\x0b, expected \xc0\0")
    descriptor(0x6496320, b"struct AlertConfig with 1 element")
    check(struct.unpack("<QQQ", read(image, ".data.rel.ro", 0x6496330, 24)) == (0, 16, 8)
          and image.slots[0x6496348] == "0x5c4f180", "format vtable")
    permit(0x6496330, 2)
    return permitted


def compiler_fields(records):
    by_path = defaultdict(list)
    result = {}
    for rec in records:
        by_path[rec["relocations"]["path"]].append(rec)
    for path, group in by_path.items():
        data = json.loads((ROOT / path).read_bytes())
        for rec in group:
            fields = data
            for key in rec["relocations"]["pointer"]:
                fields = fields[key]
            check(rec["address"] not in result, "duplicate compiler record")
            rows = []
            for r in fields:
                kind = r.get("kind", r.get("type"))
                check(kind is not None and r.get("kind", kind) == r.get("type", kind),
                      "field kind")
                rows.append((r["offset"], kind, r["addend"]))
            check(len({r[0] for r in rows}) == len(rows), "duplicate field offset")
            result[rec["address"]] = rows
    return result


# Roles are local to compiler layouts. The keys are (object size, field offset), not target VAs.
# Value pair: family of the operation and whether it is local to one compiler copy.
SERIALIZERS = {
    463: (42, 49, 72, (424, 445)),
    435: (36, 43, 66, (396, 417)),
    235: (20, 27, 50, (217,)),
    259: (25, 32, 55, (241,)),
}
ROLES = {}
for size, (name, variant, first, rest) in SERIALIZERS.items():
    ROLES[size, name] = "NodeIp"
    ROLES[size, variant] = "Ip"
    ROLES[size, first] = "serializer"
    for pos in rest:
        ROLES[size, pos] = "finish"
for size, keys in [
    (778, {202:"alloc",444:"Ip",686:"free",720:"panic_add",738:"oom",766:"free",774:"resume"}),
    (463, {293:"long_write"}),
    (435, {278:"long_write"}),
    (235, {134:"short_write",231:"panic_cleanup"}),
    (259, {145:"short_write",249:"resume",255:"panic_cleanup"}),
    (257, {161:"NodeIp",168:"variants",187:"decode"}),
    (424, {67:"alloc",180:"NodeIp",187:"variants",192:"decode",351:"free",383:"oom",412:"free",420:"resume"}),
    (236, {54:"free",87:"bytes",104:"variants",140:"free",181:"resume",192:"free",224:"free",232:"resume"}),
    (262, {58:"free",91:"bytes",108:"variants",166:"free",207:"resume",218:"free",250:"free",258:"resume"}),
]:
    ROLES.update({(size, pos): name for pos, name in keys.items()})

LOCAL = {"NodeIp", "Ip", "serializer", "finish", "variants", "decode"}


def select(shapes):
    """Input is just (start, size, [(offset, kind, addend), ...]) for every compiled slice.
    No destination, measured displacement, source bytes or plan entry is used."""
    check(len({start for start, _, _ in shapes}) == len(shapes), "duplicate shape")
    for _, _, fields in shapes:
        check(len({off for off, _, _ in fields}) == len(fields), "duplicate shape field")
    anchors = sorted(start for start, size, _ in shapes if size in SERIALIZERS)
    check(anchors, "serializer anchors")
    gaps = sorted(((b-a, a, b) for a,b in zip(anchors, anchors[1:])), reverse=True)
    cuts = [b for _,a,b in gaps[:2]]
    pool = defaultdict(list)
    for start, size, fields in shapes:
        closest = min(anchors, key=lambda a:(abs(start-a), a))
        group = sum(closest >= cut for cut in cuts)
        for off, kind, add in fields:
            role = ROLES.get((size, off))
            if role is None:
                continue
            pool[role, kind, add, group if role in LOCAL else None].append((start, off))
    chosen = {}
    for entries in pool.values():
        for start, off in entries:
            choices = [pair for pair in entries if pair[0] != start]
            if choices:
                chosen[start, off] = min(choices, key=lambda p:(abs(start-p[0]),p[0],p[1]))
    return chosen


def choose_fields(start, descriptors, selections, recorded):
    """Use a measured address only if no different function has the same role."""
    chosen = []
    for (pos, kind, _), (off, typ, reference) in zip(descriptors, recorded, strict=True):
        check((pos, kind) == (off, typ), "field order")
        peer = selections.get((start, pos))
        if peer is None:
            check(isinstance(reference, str), "missing role")
            chosen.append([pos, kind, reference])
        else:
            binding = [hex(peer[0]), peer[1]]
            check(reference == binding, "different peer")
            chosen.append([pos, kind, binding])
    return chosen


def read_peers(start, chosen, body):
    # The supplied reader may withhold the entire function being reconstructed.
    values = {}
    for _, kind, reference in chosen:
        if isinstance(reference, list):
            addr, offset = reference
            peer = int(addr, 16)
            check(peer != start, "self reference")
            at = peer + offset
            disp, = struct.unpack("<i", body(at, 4))
            values[addr, offset, kind] = at + 4 + disp
    return values


def place(start, raw, fields, plan, peers, permitted):
    out = bytearray(raw)
    occupied = set()
    destinations = []
    for (off, kind, add), (pos, typ, ref) in zip(fields, plan, strict=True):
        check((off, kind, add) == (pos, typ, -4) and 0 <= pos <= len(raw)-4, "compiler field")
        check(raw[pos:pos+4] == bytes(4) and pos not in occupied, "placeholder")
        occupied.update(range(pos, pos+4))
        if isinstance(ref, list):
            addr, shift = ref
            check(int(addr, 16) != start, "self reference")
            dest = peers[addr, shift, kind]
        else:
            dest = int(ref, 16)
        check(permitted.get(dest) == kind, "binding type")
        struct.pack_into("<i", out, pos, dest + add - start - pos)
        destinations.append(hex(dest))
    check(len(occupied) == len(fields)*4, "overlap")
    return bytes(out), destinations


def calculate(image, plan):
    records = plan["records"]
    with SCOPE.open() as handle:
        rows = [r for r in csv.DictReader(handle, delimiter="\t")
                if r["component"] == "transport" and r["published"] != "none" and int(r["differing"])]
    check(len(rows) == len(records) == 28, "census")
    fields = compiler_fields(records)
    shapes = []
    for rec, row in zip(records, rows, strict=True):
        addr = rec["address"]
        start = int(addr, 16)
        check((addr, rec["id"], rec["shard"]) == (row["address"], row["window_id"], row["file"]), "identity")
        check(image.fdes[start]["end"] == start + int(row["bytes"]), "FDE")
        shapes.append((start, int(row["bytes"]), fields[addr]))
    selection = select(shapes)
    check(len(selection) == 144 and sum(len(f) for _, _, f in shapes) == 177, "peer count")
    allowed = anchors(image, plan["direct"])
    output, log = bytearray(), []
    for rec, row in zip(records, rows, strict=True):
        start = int(rec["address"], 16)
        size = int(row["bytes"])
        src = rec["source"]
        with (ROOT / src["path"]).open("rb") as f:
            f.seek(src["offset"])
            raw = f.read(size)
        check(digest(raw) == src["body_sha256"] == rec["source_sha256"], "source digest")
        descriptors = fields[rec["address"]]
        chosen = choose_fields(start, descriptors, selection, rec["fields"])
        peers = read_peers(start, chosen, image.body)
        body, destinations = place(start, raw, descriptors, chosen, peers, allowed)
        target = image.body(start, size)
        same = sum(x == y for x, y in zip(raw, target))
        check(same == rec["raw_before"] == int(row["equal_bytes"]), "before")
        check(body == target, "placement")
        log.append(dict(start=start, offset=len(output), bytes=size, linked_sha256=digest(body),
                        gain=size-same, destinations=destinations))
        output.extend(body)
    check(len(output) == 10461 and sum(r["gain"] for r in log) == 651, "totals")
    return bytes(output), {"target_sha256": uc.SHA256, "records": log}


def replay():
    data, rows = calculate(uc.load_target(), json.loads((HERE / "plan.json").read_bytes()))
    check(data == (HERE / "placed.bin").read_bytes(), "placed bytes")
    check(rows == json.loads((HERE / "records.json").read_bytes()), "record")


if __name__ == "__main__":
    replay()
    print("28 published omitted transport windows: 9810 -> 10461 bytes, 177 fields")
