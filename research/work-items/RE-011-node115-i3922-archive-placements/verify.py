"""Place RE-011 #3922 A compiler inputs with all comparison spans withheld."""
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, "tools")
from byte_progress import compare
from elf_index import sections

if not __debug__:
    raise RuntimeError("Run without -O")
HERE = Path(__file__).resolve().parent
A = Path("research/work-items/RE-011-node115-i3922-step2-a")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "b796ac147b2f6bf74a207912dc972869861e0ea7"
INPUTS = {
    "records.json": "fd043ff95997ddea17db06ae18927548ab1c05455a336248cce2219f5565d306",
    "witnesses.json": "e4b9b6e6bd7b74064b929bb40759f06f2f8816bf787a575f58224231e99b775f",
    "control.json": "658ed5ea07a10eaa9b808e30ffdbdbb163db66aa722d061481977c4fa033a829",
}
SELECT, POINT, DROP, TASK, READER = 0x2a0bf50, 0x2a191e0, 0x29e6c90, 0x29ec2f0, 0x29f5570
# Fixed hypothesis from A's historical role witnesses, before displacement comparison.
ROLES = {
    "_rjem_malloc": 0x6355830, "_rjem_sdallocx": 0x635de30, "12handle_error": 0x141e264,
    "panic_in_cleanup": 0x1680cab, "34panic_const_async_fn_resumed_panic": 0x1681e80,
    "28panic_const_async_fn_resumed": 0x1681e60, "9drop_slow": 0x1697b60,
    "format_inner": 0x141e3a0, "Display$GT$3fmt": 0x24a7c50, "14spawn_blocking": 0x2b3ddb0,
    "JoinHandle$LT$T$GT$": 0x2e4b3d0, "10join_error": 0x29b0880,
    "5mybin11fetch_block28_": POINT, "drop_in_place$LT$mybin..fetch_block": DROP,
    "229drop_in_place$LT$mybin..lu..background": TASK, "42drop_in_place$LT$mybin..reader": READER,
}
# Four disjoint dispatches. Each preceding state table has four entries.
NEIGHBORS = {SELECT: (0x2a0b99a, 0x2a0c2ee), POINT: (0x2a0e81e, 0x2a1994e)}


def digest(b):
    return sha256(b).hexdigest()


def read_json(name):
    b = (A / name).read_bytes()
    assert digest(b) == INPUTS[name]
    return json.loads(b)


def i32(b, off=0):
    return struct.unpack_from("<i", b, off)[0]


def only(seq):
    x, = seq
    return x


def diff(a, b):
    return [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]


def masked_sections(image, rows, fill=b"\xcc"):
    # Observed VAs are used only to erase these sections, never to bind an operand.
    table = {s["name"]: s for s in sections(image) if s["flags"] & 2 and s["type"] != 8}
    spans = []
    for row in rows:
        f = row["frame"]
        spans.append((".text", row["start"], len(bytes.fromhex(row["raw"]))))
        spans.append((".eh_frame", int(f["fde"], 16), len(bytes.fromhex(f["data"]))))
        if f["lsda"]:
            spans.append((".gcc_except_table", int(f["lsda"], 16), len(bytes.fromhex(f["lsda_bytes"]))))
        for x in row["data"].values():
            if "arms" in x:
                spans.append((".rodata", int(x["base"], 16), len(bytes.fromhex(x["raw"]))))
    assert len(spans) == 15 and sum(n for _, _, n in spans) == 2797

    def at(name, a=None, n=None):
        s = table[name]
        if a is None:
            a, n = s["address"], s["size"]
        i = a - s["address"]
        assert 0 <= i and i+n <= s["size"]
        return image[s["offset"]+i:s["offset"]+i+n]

    def withheld(name, a=None, n=None):
        if name == ".text":
            assert a is not None
        b = at(name, a, n)
        if a is None:
            a = table[name]["address"]
        for section, start, size in spans:
            if section == name:
                left, right = max(0, start-a), min(len(b), start+size-a)
                if left < right:
                    b = b[:left] + fill*(right-left) + b[right:]
        return b

    return at, withheld, {k: v["address"] for k, v in table.items()}, spans


def slots(read, bases):
    got, dyn, imports = defaultdict(list), {}, {}
    names, syms = read(".dynstr"), read(".dynsym")
    plt, p = read(".plt"), bases[".plt"]
    low, high = bases[".got"], bases[".got"] + len(read(".got"))
    for name in (".rela.dyn", ".rela.plt"):
        for slot, info, add in struct.iter_unpack("<QQq", read(name)):
            if info == 8:
                dyn[slot] = add
                if low <= slot < high:
                    got[add].append(slot)
            elif (info & 0xffffffff) in (6, 7):
                off = struct.unpack_from("<I", syms, (info >> 32)*24)[0]
                sym = names[off:names.index(b"\0", off)].decode()
                if sym == "memcpy" and info & 0xffffffff == 6:
                    assert low <= slot < high and add == 0 and sym not in imports
                    imports[sym] = slot
                if sym == "_Unwind_Resume" and info & 0xffffffff == 7:
                    assert add == 0 and sym not in imports
                    imports[sym] = only(p+i for i in range(0, len(plt), 16)
                                        if plt[i:i+2] == b"\xff\x25" and p+i+6+i32(plt, i+2) == slot)
                    imports["resume_slot"] = slot
    return dyn, got, imports


def adjacent_table(read, pc):
    encoded = read(".text", pc, 16)
    assert (encoded[:3], encoded[7:]) in [
        (bytes.fromhex("488d0d"), bytes.fromhex("486304814801c8ffe0")),
        (bytes.fromhex("488d3d"), bytes.fromhex("486304874801f8ffe0")),
    ]
    return pc + 7 + i32(encoded, 3)


def ro_bindings(row, read, bases, dyn, out):
    va = row["start"]
    ro = read(".rodata")
    lo, hi = bases[".data.rel.ro"], bases[".data.rel.ro"] + len(read(".data.rel.ro"))
    locs = set()
    for pc in [0x2a0afc9, 0x2a0b1e4, 0x2a0b1f8]:
        ins = read(".text", pc, 7)
        assert ins[:3] in (b"\x48\x8d\x35", b"\x48\x8d\x3d")
        locs.add(pc + 7 + i32(ins, 3))
    bindings = {}
    for name, entry in row["data"].items():
        raw = bytes.fromhex(entry["raw"])
        if "arms" in entry:
            before, after = NEIGHBORS[va]
            lo_table, end = adjacent_table(read, before), adjacent_table(read, after)
            start = lo_table + 16
            assert end == start + len(raw) and raw == bytes(4*len(entry["arms"]))
            assert len(raw) == (40 if va == SELECT else 32)
            # Arms are the post-LTO object relocation expressions from A.
            # Undo the second dispatch's +16 bias to recover S+A at each cell.
            placed = bytearray(raw)
            fields = []
            for i, arm in enumerate(entry["arms"]):
                offset = 4*i
                arm = int(arm, 16)
                assert va <= arm < va + len(bytes.fromhex(row["raw"]))
                add = arm - va + offset - (16 if i >= 4 else 0)
                struct.pack_into("<i", placed, offset, va + add - (start + offset))
                fields.append(dict(offset=offset, kind=2, symbol_va=va, addend=add))
            out.append(dict(kind="table", owner=va, address=start, section=".rodata",
                            raw=raw.hex(), placed=placed.hex(), fields=fields,
                            donors=[dict(pc=pc, base=b) for pc, b in [(before, lo_table), (after, end)]]))
        elif "string" in entry:
            literal = entry["string"].encode()
            assert len(literal) == struct.unpack_from("<Q", raw, 8)[0] and raw[:8] == bytes(8)
            matches = [addr for addr, ptr in dyn.items() if lo <= addr < hi and
                       ro.startswith(literal, ptr - bases[".rodata"]) and ptr >= bases[".rodata"] and
                       read(".data.rel.ro", addr+8, len(raw)-8) == raw[8:]]
            if len(matches) > 1:
                assert len(matches) == 4 and literal == b"base/src/lu.rs"
                matches = [a for a in matches if a in locs]
            start = only(matches)
        else:
            assert name == ".rodata.str1.1" and ro.count(raw) == 1
            start = bases[".rodata"] + ro.index(raw)
            name = only(f["name"] for f in row["relocations"] if f["name"].startswith(".Lanon."))
        bindings[name] = start
    return bindings


def frame_rows(rows, read, bases):
    h, hdr = bases[".eh_frame_hdr"], read(".eh_frame_hdr")
    assert hdr[:4] == b"\x01\x1b\x03\x3b" and len(hdr) == 12 + 8*i32(hdr, 8)
    by_va = {h+x: h+y for x, y in struct.iter_unpack("<ii", hdr[12:])}
    ordered = sorted(by_va.values())

    def eh(addr, size):
        return read(".eh_frame", addr, size)

    def cie(addr):
        return addr + 4 - i32(eh(addr+4, 4))

    def exception(addr):
        assert eh(addr+16, 1) == b"\x04"
        return addr + 17 + i32(eh(addr+17, 4))

    for row in rows:
        va = row["start"]
        f = row["frame"]
        raw = bytes.fromhex(f["object_fde"])
        assert i32(raw) + 4 == len(raw) and i32(raw, 8) == 0
        assert i32(raw, 12) == len(bytes.fromhex(row["raw"]))
        addr = by_va[va]
        i = ordered.index(addr)
        prev, nxt = ordered[i-1], ordered[i+1]
        assert prev + 4 + i32(eh(prev, 4)) == addr
        c = cie(prev)
        assert c == cie(nxt) and eh(c+4, 4) == bytes(4)
        fields = [dict(offset=4, expression="P-CIE", base=c),
                  dict(offset=8, expression="S-P", base=va)]
        if raw[16] == 4:
            assert i32(raw, 17) == 0 and eh(c+8, 6) == b"\x01zPLR\x00" and eh(c+23, 2) == b"\x1b\x1b"
            # All three preceding LSDAs have a one-byte type offset and
            # an empty filter (-1, next 0). The zero filter terminator
            # follows the type table and the next section is 4-aligned.
            lo, hi = exception(prev), exception(nxt)
            head = read(".gcc_except_table", lo, 5)
            assert head[:2] == b"\xff\x9b" and head[2] < 128 and head[3] == 1 and head[4] < 128
            assert read(".gcc_except_table", lo + 5 + head[4], 2) == b"\x7f\0"
            types = lo + 3 + head[2]
            lsda = (types + 4) & ~3
            assert read(".gcc_except_table", types, lsda-types) == bytes(lsda-types)
            blob = bytes.fromhex(f["lsda_bytes"])
            assert lsda + len(blob) <= hi
            yield dict(kind="lsda", owner=va, address=lsda, section=".gcc_except_table",
                       raw=blob.hex(), placed=blob.hex(), fields=[],
                       donors=dict(previous=lo, previous_type_base=types, following=hi))
            fields.append(dict(offset=17, expression="S-P", base=lsda))
        else:
            assert raw[16] == 0 and eh(c+8, 4) == b"\x01zR\x00"
        placed = bytearray(raw)
        for field in fields:
            off = field["offset"]
            delta = field["base"] - (addr + off)
            struct.pack_into("<i", placed, off, -delta if off == 4 else delta)
        yield dict(kind="fde", owner=va, address=addr, section=".eh_frame",
                   raw=raw.hex(), placed=placed.hex(), fields=fields, extent=nxt-addr,
                   donors=dict(previous=prev, following=nxt, cie=c))


def place(rows, read, bases, witnesses):
    dyn, got, imports = slots(read, bases)
    result = []
    for row in rows:
        va = row["start"]
        bindings = ro_bindings(row, read, bases, dyn, result)
        raw = bytes.fromhex(row["raw"])
        placed = bytearray(raw)
        fields = []
        last = 0
        for rel in row["relocations"]:
            off, kind, add, name = (rel[k] for k in ("offset", "kind", "addend", "name"))
            assert kind in (2, 4, 9) and last <= off <= len(raw)-4 and raw[off:off+4] == bytes(4)
            assert add == (12 if (va, off) in [(SELECT, 88), (POINT, 284)] else -4)
            last = off+4
            if name in bindings:
                assert kind == 2
                base = bindings[name]
            elif name in imports:
                base = imports[name]
            else:
                role = only(x for key, x in ROLES.items() if key in name)
                assert witnesses[hex(role)]["start"] == role
                base = only(got[role]) if kind == 9 else role
            struct.pack_into("<i", placed, off, base + add - (va+off))
            fields.append(dict(offset=off, kind=kind, addend=add, name=name, base=base))
        result.append(dict(kind="code", owner=va, address=va, section=".text",
                           raw=raw.hex(), placed=placed.hex(), fields=fields))
    result.extend(frame_rows(rows, read, bases))
    return result, imports


def rejected_fields(raw, placed, actual, fields):
    assert placed == actual and placed[:-1] != actual and placed + b"\0" != actual
    for off in range(len(placed)):
        changed = placed[:off] + bytes([placed[off] ^ 1]) + placed[off+1:]
        assert changed != actual
    for field in fields:
        off = field["offset"]
        dropped = placed[:off] + raw[off:off+4] + placed[off+4:]
        assert dropped != actual
        wrong = bytearray(placed)
        struct.pack_into("<i", wrong, off, i32(placed, off)+1)
        assert wrong != actual
    return dict(flips=len(placed), omitted=len(fields), wrong_displacement=len(fields), extents=2)


def main(record):
    source, w, control = (read_json(name) for name in INPUTS)
    assert source["base"] == BASE and source["target_sha256"] == SHA
    rows = source["records"]
    owners = {row["start"]: row for row in rows}
    assert list(owners) == [SELECT, POINT, DROP, TASK, READER]
    image = Path("artifacts/node/115/hl-node").read_bytes()
    assert digest(image) == SHA
    at, withheld, bases, spans = masked_sections(image, rows)
    # Do not pass the observed code, destinations, target FDEs or LSDA
    # addresses to the placer. Arm expressions are from object RELAs.
    compiler = [
        dict(start=r["start"], raw=r["raw"], frame={k: v for k, v in r["frame"].items()
             if k in ("object_fde", "lsda_bytes")},
             data={name: {k: v for k, v in obj.items() if k in ("raw", "string", "arms")}
                   for name, obj in r["data"].items()},
             relocations=[{k: f[k] for k in ("offset", "kind", "addend", "name")}
                          for f in r["relocations"]])
        for r in rows
    ]
    output, imports = place(compiler, withheld, bases, w)
    _, zeroed, _, _ = masked_sections(image, rows, b"\0")
    assert place(compiler, zeroed, bases, w) == (output, imports)
    assert imports == source["imports"]
    assert sorted(spans) == sorted((entry["section"], entry["address"],
                                    entry.get("extent", len(bytes.fromhex(entry["raw"])))) for entry in output)
    for key, witness in w.items():
        start = int(key, 16)
        assert witness["start"] == start
        assert digest(at(".text", start, witness["end"] - start)) == witness["target_body_sha256"]

    totals = defaultdict(int)
    bodies = bytearray()
    for item in sorted(output, key=lambda x: x["kind"] != "code"):
        owner, addr, kind = item["owner"], item["address"], item["kind"]
        row, fields = owners[owner], item["fields"]
        raw, placed = bytes.fromhex(item["raw"]), bytes.fromhex(item["placed"])
        actual = at(item["section"], addr, item.get("extent", len(placed)))
        assert len(raw) == len(placed)
        item.update(raw_sha256=digest(raw), target_body_sha256=digest(actual),
                    source_body_sha256=digest(placed), length=len(placed))
        if kind == "fde":
            assert actual.hex() == row["frame"]["data"]
            assert addr+8+i32(actual, 8) == owner and i32(actual, 12) == row["end"]-owner
            assert len(actual) == i32(actual)+4
            if row["frame"]["lsda"]:
                assert addr+17+i32(actual, 17) == int(row["frame"]["lsda"], 16)
        if kind == "fde" and owner == POINT:
            assert len(placed) == 88 and len(actual) == 84
            assert placed[:4] != actual[:4] and placed[4:] == actual[4:] + bytes(4)
            item.update(status="excluded unequal extent", target=actual.hex(), aligned_comparison=None)
            continue
        assert actual == placed
        item.update(status="equal", source_offset=len(bodies), masks=[],
                    raw_differences=diff(raw, actual), placed_differences=diff(placed, actual),
                    controls=rejected_fields(raw, placed, actual, fields))
        bodies += placed
        totals[kind+"_bytes"] += len(placed)
        totals[kind+"_fields"] += len(fields)
        if kind == "code":
            assert [f["base"] for f in fields] == [f["base"] for f in row["relocations"]]
            assert placed.hex() == row["placed"] and digest(raw) == row["raw_sha256"]
            assert compare(raw, actual, fields)["relocation_qualified"]
            ref = w[hex(owner)]["prior"]
            prev = Path(ref["path"]).read_bytes()
            assert ref["encoding"] == "binary"
            prev = prev[ref["offset"]:ref["offset"] + ref["length"]]
            assert digest(prev) == ref["body_sha256"]
            item.update(prior=ref, prior_differences=diff(prev, actual), object_sha256=row["object_sha256"])
            for k in ("raw_differences", "prior_differences", "placed_differences"):
                assert item[k] == row[k]
            totals["unplaced_equal"] += len(raw) - len(item["raw_differences"])
            totals["prior_equal"] += len(raw) - len(item["prior_differences"])
            for alt in row["controls"]["alternate_targets"]:
                rel = only(f for f in row["relocations"] if f["pc"] == alt["pc"])
                off = rel["offset"]
                bad = bytearray(placed)
                struct.pack_into("<i", bad, off, int(alt["rejected"], 16)+rel["addend"]-addr-off)
                assert diff(bad, actual) == alt["differences"] and bad != actual
                totals["alternate_targets_rejected"] += 1
    assert totals == dict(code_bytes=2241, code_fields=58, table_bytes=72, table_fields=18,
                          fde_bytes=228, fde_fields=10, lsda_bytes=172, lsda_fields=0,
                          prior_equal=2094, unplaced_equal=2014, alternate_targets_rejected=14)
    assert source["combined_selector"]["size"] == 915 and control["size"] == 233
    result = dict(base=BASE, target_sha256=SHA, inputs=INPUTS, withheld=spans, imports=imports,
                  totals=totals, records=output)
    for name, data in [("records.json", (json.dumps(result, indent=2, sort_keys=True)+"\n").encode()),
                       ("placed.bin", bytes(bodies))]:
        path = HERE / name
        if record:
            path.write_bytes(data)
        assert path.read_bytes() == data
        print(name, len(data), digest(data))
    print("node115", SHA, "15 withheld intervals, 2797 bytes")
    print("5 code windows 2014 unplaced / 2094 prior / 2241 placed, 58 fields")
    print("9 new data windows, 472 bytes, 18 table fields, 10 frame fields, no masks")
    print("Excluded point FDE 88 vs 84, combined selector 915 vs 894, local Arc drop 233 vs 235")


if __name__ == "__main__":
    assert sys.argv[1:] in ([], ["--record"])
    main(bool(sys.argv[1:]))
