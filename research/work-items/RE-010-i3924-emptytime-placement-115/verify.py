"""RE-010 #3924: peer-based placement of the empty-context preflight."""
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

SOURCE = ROOT / "research/work-items/RE-010-i3924-ad23-emptytime"
START, END = 0x3becda0, 0x3bed895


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


def load():
    compiler = json.loads((SOURCE / "records.json").read_bytes())["compiler"]
    raw = bytes.fromhex((SOURCE / "rebuilt.hex").read_text())
    check(len(raw) == END-START == compiler["size"], "source")
    rows = []
    end = 0
    for ref in compiler["relocations"]:
        pos, k, a, n = (ref[key] for key in ("offset", "kind", "addend", "symbol"))
        check(pos >= end and k in (2, 4, 9) and ref["width"] == 4
              and raw[pos:pos+4] == bytes(4), "placeholder")
        check(a == -4 or (k == 2 and a in (0, 4) and n.startswith("anon.")), "addend")
        rows.append((pos, k, a, n))
        end = pos+4
    check(len(rows) == 28, "source field count")
    clock, = {n for _, k, _, n in rows if k == 2 and n.startswith("anon.")}
    return raw, rows, compiler["definitions"], bytes.fromhex(compiler["fallback"]), clock


def body(image, addr):
    end = image.fdes[addr]["end"]
    check(addr >= END or end <= START, "subject read")
    return image.body(addr, end-addr)


def ref(image, addr, pos, prefix=b"\xe8"):
    b = body(image, addr)
    check(b[pos-len(prefix):pos] == prefix, "peer opcode "+hex(addr)+"+"+hex(pos))
    return addr + pos + 4 + struct.unpack_from("<i", b, pos)[0]


def windows(file, label):
    path = ROOT / "research/byte-windows"
    file = path / (file + ".json") if file else path.with_suffix(".json")
    return [r for r in json.loads(file.read_bytes())["windows"]
            if r["target"] == "node115" and label in r["label"]]


def registered(image, row):
    addr = row["start"]
    check(image.fdes[addr]["end"] == row["end"] and digest(body(image, addr))
          == row["target_body_sha256"] == row["source"]["body_sha256"], "registered body")
    return addr


def calls(image, addr):
    # This is a byte-pattern filter; the selected two-hop paths are checked separately.
    data = body(image, addr)
    for i, byte in enumerate(data[:-4]):
        if byte == 0xe8:
            dest = addr+i+5+struct.unpack_from("<i", data, i+1)[0]
            if dest in image.fdes and not START <= dest < END:
                yield dest


def path_to(image, rows, terminal):
    pairs = [(r, middle) for r in rows for middle in calls(image, r["start"])
             if terminal in calls(image, middle)]
    check(len(pairs) == 1, "ambiguous cleanup chain")
    row, middle = pairs[0]
    return registered(image, row), middle


def literal(image, raw):
    check(len(raw) == 8, "fallback width")
    s = image.secs[".rodata"]
    ro = image.data[s["offset"]:s["offset"]+s["size"]]
    values = {s["address"]+m.start() for m in re.finditer(re.escape(raw), ro)}
    text = image.secs[".text"]
    seen = {}
    for lo, hi in ((text["address"], START), (END, text["address"] + text["size"])):
        off = text["offset"] + lo-text["address"]
        segment = image.data[off:off+hi-lo]
        for m in re.finditer(rb"\xf2\x0f\x10[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", segment):
            if m.end()+4 <= len(segment):
                dst = lo+m.end()+4+struct.unpack_from("<i", segment, m.end())[0]
                if dst in values:
                    seen[dst] = seen.get(dst, 0)+1
    check(len(seen) == 1, "fallback load ambiguity")
    return next(iter(seen)), len(values), sum(seen.values())


def bindings(image, obj):
    raw, fields, defs, floating, clock = obj
    values, log = {}, {}

    def bind(part, addr):
        name, = {n for _, _, _, n in fields if part in n}
        check(name not in values, "duplicate role")
        values[name] = addr

    # The preceding and following functions both convert and drop the same row shape.
    earlier, later = 0x3bec320, END+11
    check(image.fdes[earlier]["end"] == START-6, "earlier extent")
    collect = ref(image, earlier, 0x515)
    dispose = ref(image, earlier, 0x593)
    check(collect == ref(image, later, 0x3a5) and dispose == ref(image, later, 0x416), "peer pair")
    bind("SpecFromIter", collect)
    bind("btree..map..IntoIter", dispose)
    bind("9user_slot", ref(image, earlier, 0x87d))
    count = ref(image, earlier, 0x885)
    cleanup = ref(image, later, 0xab8)
    ring = ref(image, cleanup, 0x59)
    check(ref(image, cleanup, 0x98) == dispose, "map cleanup")
    bind("vec_deque..VecDeque", ring)
    bind("_rjem_sdallocx", ref(image, earlier, 0x422, b"\xff\x15"))
    bind("_Unwind_Resume", ref(image, cleanup, 0xc6))
    bind("16panic_in_cleanup", ref(image, earlier, 0xa3a, b"\xff\x15"))
    release = ref(image, ring, 0x242)
    check(release == ref(image, ring, 0x2ae), "nested drop")
    defaults = windows("fp-foundation", "or_default")
    bucket, insert = path_to(image, defaults, release)
    check(ref(image, bucket, 0xe8) == insert and ref(image, insert, 0x112) == release, "bucket path")
    collectors = windows("rust-alloc-p03-row-layouts", "BTreeMap::from_iter")
    tree, inner = path_to(image, collectors, ring)
    check(ref(image, tree, 0x2d) == inner and ref(image, inner, 0x2ba) == ring, "tree path")
    log.update(defaults=len(defaults), collectors=len(collectors), release=hex(release), ring=hex(ring))
    bind("btree..map..BTreeMap", tree)
    for _, _, _, n in fields:
        if "10or_default" in n:
            values[n] = {275: count, 331: bucket}[defs[n]["size"]]
    bind("16binary_search_by", ref(image, 0x3ccfa20, 0x1d8))
    bind("5touch", ref(image, 0x366f430, 0x49e))
    delay, = windows("", "Wrapped action preflight delay selector")
    bind("5delay", registered(image, delay))
    errors = windows("fp-action-dispatch", "Action wire error_drop error drop copy")
    bind("preflight..Error", registered(image, min(errors, key=lambda w: abs(w["start"]-START))))
    log["error_copies"] = len(errors)
    bind("9duplicate", ref(image, 0x3d1d060, 0xdb))
    bind("release_preflight_action", ref(image, 0x3c262a0, 0x4c0))
    bind("memcpy", ref(image, 0x3d1d060, 0xee, b"\xff\x15"))
    bind("8grow_one", ref(image, 0x38aeb70, 0x112, b"\xff\x15"))
    for role, pos in [("21duration_from_seconds", 0x22f), ("22overflowing_add_signed", 0x28c), ("8add_days", 0x2fe)]:
        bind(role, ref(image, 0x3be8990, pos, b"\xff\x15"))
    maximum = ref(image, 0x3be8990, 0x329, b"\x48\x8d\x05")
    off = image._offset(".rodata", maximum)
    check(image.data[off:off+12] == bytes.fromhex(defs[clock]["data"]), "maximum")
    values[clock] = maximum
    fallback, copies, uses = literal(image, floating)
    log.update(fallback_copies=copies, other_loads=uses)
    bind(".LCPI", fallback)
    return values, log


def predict(image, obj):
    raw, fields, *_ = obj
    values, log = bindings(image, obj)
    out = bytearray(raw)
    log["fields"] = []
    for pos, k, a, name in fields:
        addr = values[name]
        struct.pack_into("<i", out, pos, addr+a-START-pos)
        log["fields"].append(dict(offset=pos, kind=k, addend=a, symbol_address=hex(addr)))
    return bytes(out), log


def calculate(image):
    obj = load()
    linked, log = predict(image, obj)
    check(image.fdes[START]["end"] == END and linked == image.body(START, END-START), "linked body")
    log.update(start=START, end=END, target_sha256=uc.SHA256, source_sha256=digest(obj[0]),
               linked_sha256=digest(linked), raw_before=sum(a == b for a, b in zip(obj[0], linked)),
               raw_after=len(linked))
    return linked, log


if __name__ == "__main__":
    b, r = calculate(uc.load_target())
    check(b == (HERE / "linked.bin").read_bytes(), "stored body")
    check(r == json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_217_2304), "report")
    print("Empty-context preflight: 28 fields placed,", r["raw_before"], "->", len(b))
