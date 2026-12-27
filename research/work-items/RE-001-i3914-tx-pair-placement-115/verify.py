"""Predict all rel32 fields in the #115 transaction pair formatter from other windows."""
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

START, END = 0x4D99670, 0x4D99A35
ITEMS = ROOT / "research/work-items"
SRC = ITEMS / "RE-001-node115-tx-hash-pair-debug"
PEER = ITEMS / "RE-006-node115-csigner-pair-debug"
WINDOWS = ROOT / "research/byte-windows"


def check(predicate, message):
    if not predicate:
        raise ValueError(message)


def read(path):
    return json.loads(path.read_bytes())


def digest(data):
    return sha256(data).hexdigest()


def inputs():
    model, = read(SRC / "records.json")["models"]
    check(int(model["address"], 16) == START and int(model["end"], 16) == END, "source extent")
    # Only compiler fields. Discard the historical addresses, slots and referents.
    return (SRC / "bodies.bin").read_bytes(), [
        (r["offset"], r["kind"], r["addend"], r["symbol"]) for r in model["fields"]
    ]


def punctuation(image):
    peer, = read(PEER / "records.json")["records"]
    base = peer["start"]
    check(base == 0x4d99a50 and image.fdes[base]["end"] == peer["end"], "pair peer")
    raw = image.body(base, peer["end"] - base)
    window, = read(PEER / "windows.json")["windows"]
    check(window["start"] == base and digest(raw) == window["target_body_sha256"], "peer bytes")
    result = {}
    for ref in peer["relocations"]:
        if ref["kind"] == 2:
            p = ref["offset"]
            check(type(p) is int and 0 <= p <= len(raw) - 4
                  and type(ref["addend"]) is int and ref["addend"] == -4
                  and type(ref["width"]) is int and ref["width"] == 4
                  and isinstance(ref["symbol"], str) and ref["symbol"]
                  and ref["symbol"] not in result, "peer PC32")
            destination = base + p + 4 + struct.unpack_from("<i", raw, p)[0]
            check(result.setdefault(ref["symbol"], destination) == destination, "inconsistent peer")
    return result


def bindings(image):
    peer = punctuation(image)
    data = read(ITEMS / "RE-005-i3907-serialization-diagnostic-objects/records.json")["data"]
    literal, = [int(r["address"], 16) for r in data if r["size"] == 2 and
                r["section"] == ".rodata" and r["sha256"] == digest(b"\xc0\0")]
    ro = image._offset(".rodata", literal)
    check(image.data[ro:ro+2] == b"\xc0\0", "format bytes")

    # Only look up other registered functions. Do not use the pair's .text or its bindings.
    windows = [w for name in ("dep-rust-core-01", "dep-vendored-crates-01", "fp-l1-shared")
               for w in read(WINDOWS / (name + ".json"))["windows"] if w["target"] == "node115"]
    got, = [s for s in uc.sections(image.data) if s["name"] == ".got"]
    def in_got(addr):
        return got["address"] <= addr and addr + 8 <= got["address"] + got["size"] and addr % 8 == 0

    rel = image.secs[".rela.dyn"]
    records = image.data[rel["offset"]:rel["offset"]+rel["size"]]
    symbols = list(image._symtab(".dynsym", ".dynstr"))
    memcpy, = [p for p, info, add in struct.iter_unpack("<QQq", records)
               if (info & 0xffffffff) == 6 and not add and in_got(p)
               and symbols[info >> 32][0] == "memcpy"]

    def resolve(kind, name):
        if kind == 2 and name in peer:
            return peer[name], "adjacent tuple"
        if kind == 2 and name == ".Lanon.69cbc72b77d3a9ba037e2b8434ede933.4":
            return literal, "serialization literal"
        if kind == 9 and name == "memcpy":
            return memcpy, "GLOB_DAT"
        if kind == 9:
            # Legacy Rust hashes differ between builds.
            key = re.sub("17h[0-9a-f]{16}E$", "17h", name)
            match, = [w for w in windows if key in w["label"]]
        else:
            if kind == 4 and name.startswith("_ZN42_$LT$$RF$T$"):
                label = "<&ConsensusTxHash as Debug>::fmt"
            elif kind == 2 and "ConsensusTxHash$u20$as$u20$core..fmt..Debug" in name:
                label = "ConsensusTxHash::fmt"
            else:
                raise ValueError("unbound symbol " + name)
            choices = [w for w in windows if w["label"].split("@")[0] == label]
            match = min(choices, key=lambda w: abs(w["start"] - START))
        addr = match["start"]
        check(addr != START and image.fdes[addr]["end"] == match["end"] and
              digest(image.body(addr, match["end"]-addr)) == match["target_body_sha256"]
              == match["source"]["body_sha256"], "registered function")
        if kind == 9:
            slot, = [s for s, value in image.slots.items() if in_got(s) and value == hex(addr)]
            return slot, "GOT " + match["id"]
        return addr, "nearest " + match["id"]
    return resolve


def link(raw, fields, resolve):
    check(len(raw) == END - START and len(fields) == 23, "extent or count")
    out = bytearray(raw)
    log = []
    end = 0
    for pos, kind, addend, name in fields:
        check(type(pos) is int and type(kind) is int and kind in (2, 4, 9)
              and type(addend) is int and addend == -4 and isinstance(name, str) and name
              and pos >= end and raw[pos:pos+4] == bytes(4),
              "invalid relocation")
        dest, reason = resolve(kind, name)
        value = dest + addend - (START + pos) if type(dest) is int else None
        check(value is not None and -2**31 <= value < 2**31, "relocation destination")
        struct.pack_into("<i", out, pos, value)
        log.append(dict(offset=pos, kind=kind, destination=hex(dest), basis=reason))
        end = pos + 4
    return bytes(out), log


def calculate(image):
    raw, fields = inputs()
    placed, log = link(raw, fields, bindings(image))
    check(image.fdes[START]["end"] == END, "target extent")
    target = image.body(START, END-START)
    check(placed == target, "linked body differs")
    return placed, dict(target_sha256=uc.SHA256, start=START, end=END, source_sha256=digest(raw),
                        linked_sha256=digest(placed), fields=log,
                        raw_equal_before=sum(x == y for x, y in zip(raw, target)), raw_equal_after=len(placed))


if __name__ == "__main__":
    check(not sys.argv[1:], "usage: verify.py")
    linked, record = calculate(uc.load_target())
    check(linked == (HERE / "linked.bin").read_bytes() and record == read(HERE / "records.json"), "replay")
    print("Transaction pair: 23 predicted fields, 875 -> 965 / 965 raw equal")
