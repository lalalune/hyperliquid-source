"""Offline #115 placement replay for six existing consensus compiler objects."""
from collections import Counter
from hashlib import sha256
import json
import re
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

STARTS = (0x294af20, 0x294bd80, 0x480e170, 0x57e77f0, 0x5ba4680, 0x2cc00c0)


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(condition, what):
    if not condition:
        raise ValueError(what)


def unique(values, what):
    check(len(values) == 1, what)
    return values[0]


def digest(data):
    return sha256(data).hexdigest()


def section(image, name):
    sec = image.secs[name]
    check(name != ".text", "code must be read by FDE")
    return sec["address"], image.data[sec["offset"]:sec["offset"] + sec["size"]]


def imports(image):
    _, symbols = section(image, ".dynsym")
    _, names = section(image, ".dynstr")
    result = {}
    for table, kind in ((".rela.dyn", 6), (".rela.plt", 7)):
        _, entries = section(image, table)
        for addr, info, _ in struct.iter_unpack("<QQq", entries):
            if (info & 0xffffffff) != kind:
                continue
            offset = struct.unpack_from("<I", symbols, 24 * (info >> 32))[0]
            name = names[offset:names.index(b"\0", offset)].decode()
            if kind == 6 and name in ("memcpy", "memcmp"):
                check(name not in result, "duplicate import")
                result[name] = addr
            if kind == 7 and name == "_Unwind_Resume":
                base, plt = section(image, ".plt")
                # x86-64 PLT entry starts with jmp *disp32(%rip).
                result[name] = unique([
                    base + i for i in range(0, len(plt)-5, 16)
                    if plt[i:i+2] == b"\xff\x25" and
                    base + i + 6 + struct.unpack_from("<i", plt, i+2)[0] == addr
                ], "unwind trampoline")
    check(set(result) == {"memcpy", "memcmp", "_Unwind_Resume"}, "missing import")
    return result


def registered(image, roles):
    addresses, cache = {}, {}
    for name, path in roles["anchors"].items():
        if path not in cache:
            cache[path] = json.loads((ROOT / path).read_bytes())["windows"]
        row = unique([w for w in cache[path] if w["id"] == name], name)
        start, end = row["start"], row["end"]
        check(row["target"] == "node115" and image.fdes[start]["end"] == end, "callee extent")
        check(digest(image.body(start, end-start)) == row["target_body_sha256"], "callee digest")
        addresses[name] = start
    # The prior fold analysis measures this call. No implementation claim.
    check(image.fdes[0x38d9c60]["end"] == 0x38d9c60 + 636, "opaque callee")
    addresses["opaque-external"] = 0x38d9c60
    return addresses


def pointers(image, address, name):
    sec = image.secs[name]
    start = sec["address"]
    return [k for k, value in image.slots.items()
            if value == hex(address) and start <= k <= start + sec["size"] - 8]


def nearest(candidates, address):
    ranks = sorted((abs(v - address), v) for v in candidates)
    check(ranks and (len(ranks) == 1 or ranks[0][0] != ranks[1][0]), "ambiguous nearby data")
    return ranks[0][1]


def data_bindings(image, callees):
    base, ro = section(image, ".rodata")
    data_base, data = section(image, ".data.rel.ro")

    def record(addr, length):
        pos = addr - data_base
        check(0 <= pos <= len(data)-length, "data range")
        return data[pos:pos+length]

    def location(addr, suffix, line, column):
        length, ln, col = struct.unpack("<QII", record(addr+8, 16))
        pos = int(image.slots[addr], 16) - base
        check(0 < length <= 512 and 0 <= pos <= len(ro)-length and
              ro[pos:pos+length].endswith(suffix) and (ln, col) == (line, column), "location")

    # An adjacent visitor loads a serde overflow Location before calling the panic slot.
    peer = 0x480e060
    check(image.fdes[peer]["end"] == 0x480e168, "visitor extent")
    ins = image.body(peer + 0xfb, 13)
    check(ins[:3] == b"\x48\x8d\x3d" and ins[7:9] == b"\xff\x15", "visitor instruction")
    overflow = peer + 0xfb + 7 + struct.unpack_from("<i", ins, 3)[0]
    panic = peer + 0xfb + 13 + struct.unpack_from("<i", ins, 9)[0]
    check(image.slots.get(panic) == hex(callees["node115-std-1681da0"]), "visitor panic")
    location(overflow, b"/serde_core/src/de/value.rs", 1096, 17)

    text = b"struct ValidatorConfig with 2 elements"
    descriptors = [slot for match in re.finditer(re.escape(text), ro)
                   for slot in pointers(image, base + match.start(), ".data.rel.ro")
                   if record(slot+8, 8) == struct.pack("<Q", len(text))]
    check(len(descriptors) == 4, "description copies")
    desc = nearest(descriptors, overflow)
    check(record(desc+8, 8) == struct.pack("<Q", len(text)), "description length")
    method = callees["node115-json-serde-format-5c4f180"]
    tables = [slot-24 for slot in pointers(image, method, ".data.rel.ro")
              if record(slot-24, 24) == struct.pack("<QQQ", 0, 16, 8) and slot-24 not in image.slots]
    formatter = nearest(tables, desc)

    mode = unique(pointers(image, callees["node115-foundation-build-mode-text-1568de0"],
                           ".data"), "build mode")
    table = unique(pointers(image, callees["node115-btree-once-w12-1568980"],
                            ".data.rel.ro"), "once method") - 24
    check(record(table, 24) == struct.pack("<QQQ", 0, 8, 8) and table not in image.slots, "once table")
    location(table + 40, b"/library/std/src/sync/once.rs", 219, 20)
    return {"description": desc, "formatter": formatter, "overflow": overflow,
            "mode": mode, "once-table": table, "once-location": table+40}, len(tables)


def compiler(spec):
    path = ROOT / "research/work-items" / spec["packet"]
    model = json.loads((path / "records.json").read_bytes())["models"][spec["index"]]
    check(int(model["address"], 16) == spec["start"], "record identity")
    offset = model["source_offset"]
    raw = (path / "bodies.bin").read_bytes()[offset:offset+model["bytes"]]
    check(digest(raw) == model["body_sha256"], "compiler digest")
    # Deliberately exclude target addresses, measured slots and comparison results.
    fields = [(f["offset"], f["kind"], f["addend"]) for f in model["fields"]]
    return raw, fields


def place(image, start, raw, fields, roles, callees, dynamic, data):
    check([p for p, _, _ in fields] == [p for p, _ in roles], "field list")
    result, report, last = bytearray(raw), [], 0
    for (pos, kind, addend), (_, name) in zip(fields, roles, strict=True):
        check(last <= pos <= len(raw)-4 and raw[pos:pos+4] == bytes(4), "placeholder")
        last = pos + 4
        check(addend == (20 if name == "mode" and pos in (64, 459) else -4), "addend")
        if name in data:
            check(kind == 2, "data kind")
            addr, basis = data[name], "data"
        elif name in dynamic:
            check(kind == (4 if name == "_Unwind_Resume" else 9), "import kind")
            addr, basis = dynamic[name], "import"
        elif kind == 9:
            addr = unique(pointers(image, callees[name], ".got"), "callee slot")
            basis = "opaque" if name == "opaque-external" else "registered slot"
        else:
            check(kind == 4, "direct kind")
            addr, basis = callees[name], "registered call"
        if kind == 4:
            check(raw[pos-1] == 0xe8, "call opcode")
        if kind == 9:
            check(raw[pos-2:pos] in (b"\xff\x15", b"\x8b\x2d", b"\x8b\x35"), "GOT opcode")
        struct.pack_into("<i", result, pos, addr + addend - start - pos)
        report.append(dict(offset=pos, kind=kind, addend=addend, role=name, basis=basis, address=hex(addr)))
    return bytes(result), report


def predict(image, roles):
    check(tuple(r["start"] for r in roles["functions"]) == STARTS, "function order")
    callees = registered(image, roles)
    dynamic = imports(image)
    data, copies = data_bindings(image, callees)
    results = []
    for row in roles["functions"]:
        raw, fields = compiler(row)
        linked, evidence = place(image, row["start"], raw, fields, row["roles"], callees, dynamic, data)
        results.append((row["start"], raw, linked, evidence))
    return results, copies


def calculate(image):
    roles = json.loads((HERE / "roles.json").read_bytes())
    results, copies = predict(image, roles)
    blob, records, counts = bytearray(), [], Counter()
    for start, raw, linked, fields in results:
        end = start + len(raw)
        check(image.fdes[start]["end"] == end, "function extent")
        check(image.body(start, len(raw)) == linked, f"placement {start:#x}")
        counts.update(field["basis"] for field in fields)
        records.append(dict(start=start, end=end, offset=len(blob), fields=fields,
                            source_sha256=digest(raw), linked_sha256=digest(linked),
                            raw_before=sum(x == y for x, y in zip(raw, linked)), raw_after=len(linked)))
        blob.extend(linked)
    return bytes(blob), dict(target_sha256=uc.SHA256, counts=dict(counts), formatter_candidates=copies,
                             records=records)


if __name__ == "__main__":
    body, document = calculate(uc.load_target())
    check(body == (HERE / "linked.bin").read_bytes(), "linked bytes")
    check(document == json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_223_0204), "records")
    print("Six consensus placements", len(body), document["counts"])
