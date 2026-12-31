"""Static #3924 HIP-3 key selector placement. Neither input is executed."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
SRC = ITEMS / "RE-010-i3924-ad23-hipkeys"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc
from byte_progress import compare

LAYOUTS = {
    "central": (0x2947ff0, 1801, "CGU1 NoopAux"),
    "recording": (0x52564e0, 1775, "CGU2 LiveAux"),
    "timed": (0x5256bd0, 1775, "CGU2 NoopAux"),
}
# Key pair collector, singleton insert, propagated error drop and set drop.
SUPPORT = ((0x22bbd20, 0x26d5bb0, 0x2931e00, 0x2474630),
           (0x5348180, 0x51d26b0, 0x51c0fd0, 0x51b1980))


def _strict_object_pairs_224_0234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, what):
    if not ok:
        raise ValueError(what)


def digest(data):
    return sha256(data).hexdigest()


def inputs():
    blob = (SRC / "bodies.bin").read_bytes()
    records = json.loads((SRC / "records.json").read_bytes())["records"]
    offset = 0
    out = {}
    for name, rec in zip(LAYOUTS, records, strict=True):
        start, size, _ = LAYOUTS[name]
        raw = blob[offset:offset+size]
        require(rec["copy"] == name and rec["start"] == start and rec["end"] == start+size
                and rec["source_offset"] == offset and digest(raw) == rec["source_body_sha256"], "source")
        # No target bytes, field bindings, target table addresses or observed arms.
        refs = [(r["offset"], r["kind"], r["addend"], r["symbol"]) for r in rec["relocations"]]
        out[name] = raw, refs, rec["data"]
        offset += size
    require(offset == len(blob), "compiler extent")
    return out


def pc(body, start, pos):
    return start + pos + 4 + struct.unpack_from("<i", body, pos)[0]


def jump_table(ro, address, start, desc):
    fields = desc["fields"]
    require(len(fields) == 18 and bytes.fromhex(desc["raw"]) == bytes(72), "table length")
    arms = []
    for i, f in enumerate(fields):
        require(f["offset"] == 4*i and f["width"] == 4 and f["kind"] == 2
                and f["symbol"] == ".text.select", "table field")
        arms.append(start + f["addend"] - 4*i)
    matches = []
    first = arms[0]-address
    for i, (disp,) in enumerate(struct.iter_unpack("<i", ro[:len(ro)//4*4])):
        if disp != first-4*i or 4*i+72 > len(ro):
            continue
        base = address + 4*i
        if all(base+d == arm for d, arm in zip(struct.unpack_from("<18i", ro, i*4), arms)):
            matches.append(base)
    require(len(matches) == 1, "table ambiguity")
    return matches[0]


def registered(image):
    windows = {}
    for name in ("fp-action-dispatch", "fp-dex-registry", "dep-rust-alloc-01",
                 "dep-rust-alloc-02", "exact-copies"):
        rows = json.loads((ROOT / f"research/byte-windows/{name}.json").read_bytes())["windows"]
        for w in rows:
            if w["target"] == "node115":
                windows[w["start"]] = w

    def witness(addr):
        row = windows[addr]
        require(addr not in [p for p, _, _ in LAYOUTS.values()] and
                row["end"] == image.fdes[addr]["end"], "registered helper")
        body = image.body(addr, row["end"]-addr)
        require(digest(body) == row["target_body_sha256"], "helper identity")
        if addr == 0x5348180:
            # The large-layout pair collector is still qualified only outside fields.
            source = row["source"]
            data = (ROOT / source["path"]).read_bytes()
            data = data[source["offset"]:source["offset"]+source["length"]]
            ref = row["relocations"]
            fields = json.loads((ROOT / ref["path"]).read_bytes())
            for k in ref["pointer"]:
                fields = fields[k]
            require(digest(data) == source["body_sha256"] and
                    compare(data, body, fields)["relocation_qualified"], "pair collector")
        else:
            require(row["target_body_sha256"] == row["source"]["body_sha256"], "registered body")
        return row["label"], body
    return witness


def selectors(witness, layout):
    def family(packet):
        records = json.loads((ITEMS / packet / "records.json").read_bytes())["records"]
        return [r for r in records if r["description"].startswith(layout+" ")]

    parsers = family("RE-010-i3924-action-dispatch-perp-coin-parsers-wave4")
    coin, = [r["start"] for r in parsers if r["family"].startswith("drv_perp_")]
    dex, = [r["start"] for r in parsers if r["family"].startswith("drv_dex_")]
    witness(coin)
    witness(dex)
    maps = {}
    for row in family("RE-010-i3924-action-dispatch-map-single-dex-wave5"):
        addr = row["start"]
        _, raw = witness(addr)
        collect, parse, _ = [pc(raw, addr, r["offset"]) for r in row["relocations"]]
        require(parse == dex, "parser family")
        stride = int(row["family"].removeprefix("drv_stride"))
        if stride == 32:
            label, _ = witness(collect)
            # Both layouts have 32-byte stride. Only the collector distinguishes the two models.
            width, = re.findall(r"\((1|4)-byte value\)", label)
            tag = {"4": 6, "1": 12}[width]
        else:
            tag = {40: 7, 48: 8, 56: 13}[stride]
        require(tag not in maps, "duplicate specialization")
        maps[tag] = addr
    require(set(maps) == {6, 7, 8, 12, 13}, "map family")
    return coin, maps


def anchors(image, data):
    witness = registered(image)
    def slot(addr):
        found, = [s for s, value in image.slots.items() if value == hex(addr)]
        return found

    witness(0x434fae0)
    witness(0x446af70)
    got = {"resolve": slot(0x434fae0), "lookup": slot(0x446af70), "_rjem_sdallocx": slot(0x635de30),
           "unwrap_failed": slot(0x1680c30), "panic_in_cleanup": slot(0x1680cab)}
    syms = list(image._symtab(".dynsym", ".dynstr"))
    rel = image.secs[".rela.plt"]
    entries = image.data[rel["offset"]:rel["offset"]+rel["size"]]
    unwind, = [i for i, (_, info, _) in enumerate(struct.iter_unpack("<QQq", entries))
               if info & 0xffffffff == 7 and syms[info >> 32][0] == "_Unwind_Resume"]
    resume = image.secs[".plt"]["address"] + 16*(unwind+1)

    # Three independent caller sites each take the same message, vtable and location.
    triples = set()
    for start, field in ((0x22e56a0, 1372), (0x2382fa0, 1313), (0x2382fa0, 1365)):
        code = image.body(start, image.fdes[start]["end"]-start)
        require([code[field+i-3:field+i] for i in (0, 7, 14)] ==
                [b"\x48\x8d\x3d", b"\x48\x8d\x0d", b"\x4c\x8d\x05"], "unwrap peer")
        triples.add(tuple(pc(code, start, field+i) for i in (0, 7, 14)))
    (message, table, location), = triples
    for addr, part, section in ((message, "message", ".rodata"), (table, "vtable", ".data.rel.ro"),
                                (location, "location", ".data.rel.ro")):
        pos = image._offset(section, addr)
        raw = bytes.fromhex(data[part]["raw"])
        require(image.data[pos:pos+len(raw)] == raw, part)
    pos = image._offset(".rodata", int(image.slots[location], 16))
    path = bytes.fromhex(data["path"])
    require(image.data[pos:pos+len(path)] == path, "panic file")
    return witness, got, resume, (message, table, location), int(image.slots[table], 16)


def predict(name, case, fixed, ro, address):
    start, size, layout = LAYOUTS[name]
    witness, got, resume, diagnostic, row_drop = fixed
    raw, refs, data = case
    output = bytearray(raw)
    coin, maps = selectors(witness, layout)
    pair, insert, error, release = SUPPORT[name != "central"]
    for addr in (pair, insert, error, release):
        witness(addr)
    constants = dict(zip((data[k]["symbol"] for k in ("message", "vtable", "location")), diagnostic))
    constants[data["table"]["symbol"]] = jump_table(ro, address, start, data["table"])
    roles = {"8IntoIter": pair, "3hip4coin": coin, "8RowError": row_drop, "12insert_entry": insert,
             "3hip6insert": insert, "3hip5Error": error, "4Drop4drop": release, "_Unwind_Resume": resume}
    require(len(raw) == size and Counter(kind for _, kind, _, _ in refs) == {2: 10, 4: 15, 9: 11},
            "field count")
    log, end = [], 0
    for pos, kind, addend, symbol in refs:
        require(pos >= end and raw[pos:pos+4] == bytes(4) and addend == -4, "placeholder")
        single = re.search(r"6singleKh([0-9a-f])_", symbol)
        if kind == 2:
            dest = constants[symbol]
        elif kind == 4 and single:
            dest = maps[int(single[1], 16)]
        else:
            dest, = [v for key, v in (roles if kind == 4 else got).items() if key in symbol]
        struct.pack_into("<i", output, pos, dest + addend - start - pos)
        log.append(dict(offset=pos, kind=kind, destination=hex(dest)))
        end = pos + 4
    return bytes(output), log


def calculate(image):
    cases = inputs()
    fixed = anchors(image, cases["central"][2])
    section = image.secs[".rodata"]
    at = section["offset"]
    ro = memoryview(image.data)[at:at+section["size"]]
    results = {k: predict(k, v, fixed, ro, section["address"]) for k, v in cases.items()}
    data, records = bytearray(), []
    for name, (body, fields) in results.items():
        start, size, _ = LAYOUTS[name]
        require(image.fdes[start]["end"] == start+size and image.body(start, size) == body, "selector bytes")
        raw = cases[name][0]
        records.append(dict(start=start, offset=len(data), source_sha256=digest(raw),
                            linked_sha256=digest(body), fields=fields,
                            raw_before=sum(x == y for x, y in zip(raw, body)), raw_after=size))
        data.extend(body)
    return bytes(data), dict(target_sha256=uc.SHA256, records=records)


if __name__ == "__main__":
    blob, report = calculate(uc.load_target())
    require(blob == (HERE / "placed.bin").read_bytes(), "linked output")
    require(report == json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_224_0234), "report")
    print("HIP-3 selection: 108 operands, 4940 -> 5351/5351 raw equal")
