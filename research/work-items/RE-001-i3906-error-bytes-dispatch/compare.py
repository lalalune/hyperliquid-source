"""Compare tiny #115 dispatch methods to their actual compiler sections and table slots."""
from collections import Counter, defaultdict
import csv
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, load_registry, require
from elf_index import sections

PACKET = Path("research/work-items/RE-001-i3906-error-bytes-dispatch")
PAIRS = Path("research/work-items/RE-001-i11355-w14-copy-destination-table/pairs.tsv")
SHARD = "research/byte-windows/foundation-short-dispatch.json"
PREFIX = "node115-foundation-short-dispatch-"
ELF = "artifacts/node/115/hl-node"
VECTOR, MUT = 0x161be20, 0x161bd80
ORIGINALS = {"0x14c58a0", "0x14cb8c0", "0x146ad60"}
ROLES = {"error": {6: "source", 9: "cause", 10: "provide"},
         "static": {3: "static_is_unique", 4: "static_drop"}}


def digest(b):
    return sha256(b).hexdigest()


def object_parts(path):
    """Read .o section names, offsets and all selected table relocations before the ELF."""
    raw = Path(path).read_bytes()
    require(struct.unpack_from("<HH", raw, 16) == (1, 62), "x86-64 ET_REL")
    sec = sections(raw)
    data = {s["name"]: raw[s["offset"]:s["offset"]+s["size"]] for s in sec}
    strings = data[".strtab"]
    names = []
    for pos, info, _, idx, value, size in struct.iter_unpack("<IBBHQQ", data[".symtab"]):
        name = strings[pos:strings.index(0, pos)].decode()
        if info & 15 == 3:
            name = sec[idx]["name"]
        names.append((name, idx, value))

    def refs(section):
        out = {}
        for off, info, addend in struct.iter_unpack("<QQq", data.get(".rela" + section, b"")):
            sym, idx, val = names[info >> 32]
            require(off not in out, "duplicate offset")
            out[off] = (info & 0xffffffff, sym, sec[idx]["name"], val + addend)
        return out

    return data, refs


def custom_descriptions(directory):
    records = {}
    for family, marker, fields in (("hex", "FromHexError", {21: 14, 28: 17}),
                                   ("chrono", "ParseError", {3: 41}),
                                   ("rocks", "rocksdb..Error", {})):
        data, refs = object_parts(directory / (family + ".o"))
        section, = [s for s in data if s.startswith(".text.") and marker in s and "11description" in s]
        table, = [s for s in data if s.startswith(".data.rel.ro.")
                  and refs(s).get(64, (0, "", ""))[2] == section]
        require(len(data[table]) == 88 and refs(table)[64][0] == 1, family)
        require(set(refs(section)) == set(fields), "description fields")
        literals = {}
        for off, (kind, name, dest, addend) in refs(section).items():
            require(kind == 2 and addend == -4 and len(data[dest]) == fields[off], family)
            literals[off] = data[dest]
        records[family] = (data[section], literals, section, struct.unpack_from("<QQ", data[table], 8))
    return records


def local_object(path):
    data, refs = object_parts(path)

    def table(marker):
        tables = [refs(s) for s in data if s.startswith(".data.rel.ro.")
                  and any(marker in r[1] for r in refs(s).values())]
        require(len(tables) == 1, marker)
        return tables[0]

    err = table("Error7provide")
    buf = table("bytes12static_clone")
    require(set(err) == set(range(24, 88, 8)) and set(buf) == set(range(0, 40, 8)), "layout")
    require(all(r[0] == 1 and r[3] == 0 for r in (*err.values(), *buf.values())), "table fields")
    require(refs(err[40][2]) == {24: err[32]}, "Display supertrait")
    require("static_to_vec" in buf[8][1] and "static_to_mut" in buf[16][1], "copy adapters")
    require(err[48] == err[72] and "Error5cause" in err[72][1], "merged defaults")
    require("static_is_unique" in buf[24][1] and "static_drop" in buf[32][1], "Bytes")
    methods, symbols = {}, {}
    for key, table_data in (("error", err), ("static", buf)):
        for i, role in ROLES[key].items():
            _, name, section, _ = table_data[i*8]
            require(section.startswith(".text.") and not refs(section), role)
            methods[role] = data[section]
            symbols[role] = name

    def neighbor(ref, marker, pos):
        section = ref[2]
        require(marker in section, marker)
        rr = refs(section)
        require(set(rr) == {pos} and rr[pos][0] == 2 and rr[pos][3] == -4, "PC32")
        return data[section], pos, data[rr[pos][2]]

    neighbors = {"description": neighbor(err[64], "description", 3),
                 "type_id": neighbor(err[56], "type_id", 6),
                 "clone": neighbor(buf[0], "static_clone", 22)}
    require(len(neighbors["description"][2]) == 40, "description size")
    require(len(neighbors["type_id"][2]) == 16, "TypeId size")
    require(len(neighbors["clone"][2]) == 40, "clone table size")
    neighbors["custom"] = custom_descriptions(Path(path).parent)
    return methods, symbols, neighbors


def destination(code, addr, witness):
    raw, off, _ = witness
    require(len(code) == len(raw) and code[:off] == raw[:off] and
            code[off+4:] == raw[off+4:], "neighbor shape")
    return addr + off + 4 + struct.unpack_from("<i", code, off)[0]


def fields(literals):
    return [dict(offset=i, width=4, kind=2, addend=-4) for i in literals]


def verify_table(family, base, words, body, read, get, neighbors):
    """Require native slot layout, anchor methods, and independently resolved back references."""
    if family == "static":
        require(words[1:3] == [VECTOR, MUT], "copy pair")
        require(destination(body(words[0]), words[0], neighbors["clone"]) == base, "clone target")
        return {}
    drop, size, align, debug, display, other, src, tid, desc, cause, provide = words
    require(align and not align & (align-1) and not size % align, "layout")
    require(get(other, 4) == [drop, size, align, display], "Display supertrait")
    type_addr = destination(body(tid), tid, neighbors["type_id"])
    info = {"type_addr": type_addr, "type_sha256": digest(read(type_addr, 16))}
    code = body(desc)
    for key, (local, literals, symbol, layout) in neighbors["custom"].items():
        if layout != (size, align) or len(local) != len(code):
            continue
        if not compare(local, code, fields(literals))["relocation_qualified"]:
            continue
        messages = []
        for off, data in literals.items():
            dest = desc + off + 4 + struct.unpack_from("<i", code, off)[0]
            require(read(dest, len(data)) == data, "custom description literal")
            messages.append(dest)
        return dict(info, variant=key, messages=messages)
    message = destination(code, desc, neighbors["description"])
    require(read(message, 40) == neighbors["description"][2], "description literal")
    return dict(info, variant="default", messages=[message])


def scan(image, methods, neighbors, leads):
    rel = {a: v for a, k, v, s in image.relocations() if k == 8 and not s}
    section = image.named[".data.rel.ro"]
    lo, hi = section["address"], section["address"] + section["size"]
    text = image.named[".text"]
    text_lo, text_hi = text["address"], text["address"] + text["size"]

    def read(addr, n):
        off = image.offset(addr)
        require(image.offset(addr+n-1) == off+n-1, "discontinuous read")
        return image.blob[off:off+n]

    def get(addr, n):
        require(lo <= addr <= hi - n*8 and addr % 8 == 0, "table range")
        raw = struct.unpack("<" + "Q"*n, read(addr, n*8))
        return [rel.get(addr+8*i, word) for i, word in enumerate(raw)]

    def body(addr):
        start, end = image.exact_fde(addr)
        require(text_lo <= start < end <= text_hi, "text")
        return read(start, end-start)

    refs = defaultdict(set)
    for address, value in rel.items():
        if value in leads:
            refs[value].add(address)
    tables = {}
    roles = defaultdict(list)
    controls = Counter()
    attempts = set()
    for addr in sorted(leads):
        for ptr in sorted(refs[addr]):
            for family, names in ROLES.items():
                for i, role in names.items():
                    if body(addr) != methods[role]:
                        continue
                    base = ptr - i*8
                    if (family, base) in attempts:
                        continue
                    attempts.add((family, base))
                    n = 11 if family == "error" else 5
                    if not lo <= base <= hi-n*8 or base % 8:
                        continue
                    words = get(base, n)
                    # Check the full relocation layout, including a possible null drop.
                    slots = set(range(n)) if family == "static" else set(range(3, 11))
                    if family == "error" and words[0]:
                        slots.add(0)
                    if {k for k in range(n) if base+8*k in rel} != slots:
                        continue
                    if not all(words[k] in image.fde_ends for k in slots if family == "static" or k != 5):
                        continue
                    if family == "error" and not lo <= words[5] <= hi-32:
                        continue
                    try:
                        info = verify_table(family, base, words, body, read, get, neighbors)
                    except ValueError:
                        continue
                    require(base not in tables, "ambiguous table")
                    tables[base] = dict(family=family, address=base, words=words, **info)
                    for slot, name in names.items():
                        member = words[slot]
                        if member in leads and body(member) == methods[name]:
                            roles[member].append((base, slot, name))
                    # Redirect the supertrait or adapter. Separately corrupt the
                    # neighbor's disp32 while preserving all non-operand bytes.
                    j, off = (5, 8) if family == "error" else (1, 1)
                    bad = words.copy()
                    bad[j] += off
                    index = 8 if family == "error" else 0
                    key = "description" if family == "error" else "clone"
                    code = bytearray(body(words[index]))
                    change = neighbors[key][1]
                    edit = "wrong_displacement"
                    if info.get("variant", "default") != "default":
                        offsets = neighbors["custom"][info["variant"]][1]
                        change = next(iter(offsets), 0)
                        if not offsets:
                            edit = "wrong_opcode"
                    code[change] ^= 1
                    for label, row, reader in [
                        ("wrong_neighbor", bad, body),
                        (edit, words, lambda a: bytes(code) if a == words[index] else body(a)),
                    ]:
                        try:
                            verify_table(family, base, row, reader, read, get, neighbors)
                        except ValueError:
                            controls[label] += 1
                        else:
                            raise ValueError("accepted " + label)
    accepted = {}
    for addr, hits in roles.items():
        if refs[addr] == {t+8*i for t, i, name in hits}:
            accepted[addr] = sorted(hits)
    return accepted, tables, controls, refs


def encode(d):
    return (json.dumps(d, separators=(",", ":"), ensure_ascii=False, sort_keys=True) + "\n").encode()


def already_compared():
    with (PACKET/"already.tsv").open() as f:
        return {int(r["start"], 16): r["window"] for r in csv.DictReader(f, delimiter="\t")}


def measure(directory):
    methods, symbols, neighbors = local_object(directory / "dispatch.o")
    # This is an input selection, not a source or ownership assertion.
    require(digest(PAIRS.read_bytes()) == "63c7e02bfe15d92f3ed04517f292287bd59c7ef61da34442b2461013c74b3671",
            "copy list changed")
    with PAIRS.open() as stream:
        leads = {int(r["copy"], 16): r["source_window"] for r in csv.DictReader(stream, delimiter="\t")
                 if r["decision"] == "accept" and r["original"] in ORIGINALS}
    require(len(leads) == 283, "copy list")
    image = load_image()
    hits, tables, controls, refs = scan(image, methods, neighbors, leads)
    # These three were already represented in the registry at 6fe016f389.
    previous = {0x15c3470, 0x175cbf0, 0x2e22480}
    descriptions = {}
    for base, info in tables.items():
        key = info.get("variant", "default")
        if key in ("chrono", "hex"):
            descriptions[info["words"][8]] = (base, key)
    blob = bytearray()
    offsets = {}
    records, excluded = [], []
    for addr in sorted(set(leads) | set(descriptions)):
        start, end = image.exact_fde(addr)
        data = image.blob[image.offset(addr):image.offset(end-1)+1]
        if addr in descriptions:
            base, key = descriptions[addr]
            role = key + "::description"
            local, literals, symbol, _ = neighbors["custom"][key]
            rels = fields(literals)
            references = [(base, 8, role)]
            dep = "vendored-crates"
        elif addr not in hits or addr in previous:
            reason = "already registered" if addr in previous else "no complete table attribution"
            excluded.append(dict(start=addr, end=end, pair=leads[addr], role_exclusion=reason,
                                 body_sha256=digest(data), references=sorted(refs[addr])))
            continue
        else:
            references = hits[addr]
            roles = sorted({name for base, i, name in references})
            role = "/".join(roles)
            local = methods[roles[0]]
            require(all(methods[name] == local for name in roles), "slot aliases")
            symbol = symbols[roles[0]]
            rels = []
            dep = "vendored-crates" if role.startswith("static_") else "rust-core"
        result = compare(local, data, rels)
        require(result["relocation_qualified"], role)
        if symbol not in offsets:
            offsets[symbol] = len(blob)
            blob.extend(local)
        offset = offsets[symbol]
        require(bytes(blob[offset:offset+len(local)]) == local, "symbol collision")
        masked = {i for r in rels for i in range(r["offset"], r["offset"]+4)}
        for i in range(len(data)):
            if i in masked:
                continue
            bad = bytearray(data)
            bad[i] ^= 1
            require(not compare(local, bad, rels)["relocation_qualified"], "edited body")
            controls["body_flips"] += 1
        for r in rels:
            require(not compare(local, data, [v for v in rels if v != r])["relocation_qualified"],
                    "unneeded mask")
            controls["omitted_fields"] += 1
            p = r["offset"]
            dest = addr + p + 4 + struct.unpack_from("<i", data, p)[0]
            text = literals[p]
            require(image.blob[image.offset(dest+1):image.offset(dest+1)+len(text)] != text,
                    "displaced literal")
            controls["shifted_literals"] += 1
        records.append(dict(id=PREFIX+f"{addr:x}", start=start, end=end, role=role, symbol=symbol,
                            source_offset=offset, source_body_sha256=digest(local),
                            target_body_sha256=digest(data), pair=leads.get(addr),
                            dependency=dep, slots=references, relocations=rels, comparison=result))
    summary = dict(windows=len(records), bytes=sum(r["end"]-r["start"] for r in records),
                   raw_equal_bytes=sum(r["comparison"]["raw_equal_bytes"] for r in records),
                   raw_windows=sum(r["comparison"]["raw_equal"] for r in records),
                   roles=Counter(r["role"] for r in records),
                   tables=Counter(t["family"] for t in tables.values()),
                   excluded=Counter(r["role_exclusion"] for r in excluded), rejected_edits=controls)
    known = already_compared()
    new = [r for r in records if r["start"] not in known]
    require(len(new) + len(known) == len(records), "unexpected prior comparison")
    summary.update(already_compared=len(known), new_windows=len(new),
                   new_bytes=sum(r["end"]-r["start"] for r in new),
                   new_raw_equal_bytes=sum(r["comparison"]["raw_equal_bytes"] for r in new))
    print("Linux x86-64 node #115", SHA256)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return (dict(schema_version=1, target=ELF, target_sha256=SHA256, captured_binary_executed=False,
                 summary=summary, tables=[tables[k] for k in sorted(tables)],
                 excluded=excluded, records=records), bytes(blob))


def windows(doc):
    evidence = str(PACKET/"records.json")
    rows = []
    covered = already_compared()
    for i, r in enumerate(doc["records"]):
        if r["start"] in covered:
            continue
        w = {k: r[k] for k in ("id", "start", "end", "dependency", "target_body_sha256")}
        label = ("bytes 1.11.1 " if r["role"].startswith("static_") else
                 "core::error::Error " if r["dependency"] == "rust-core" else
                 "chrono 0.4.41 " if r["role"].startswith("chrono") else "rustc-hex 2.1.0 ")
        w.update(label=label+r["role"]+f" dispatch at {r['start']:#x}", component="foundation", target="node115",
                 source=dict(path=str(PACKET/"bodies.bin"), encoding="binary", offset=r["source_offset"],
                             length=r["end"]-r["start"], body_sha256=r["source_body_sha256"]),
                 source_kind="rustc 1.95.0 unmodified compiler section selected by its object table",
                 boundary_basis="Complete .text FDE, relative table slots and neighboring dispatch targets checked",
                 evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"]))
        rows.append(w)
    return {"schema_version": 1, "windows": rows}


def register(doc, blob):
    # Only this evidence and this new shard. No replacement of existing candidates.
    registry = Path("research/byte-windows.json")
    raw = registry.read_bytes()
    reg = json.loads(raw)
    require(encode(reg) == raw and SHARD not in reg["shards"] and not Path(SHARD).exists(), "new shard only")
    intervals = sorted((w["start"], w["end"]) for w in load_registry(".")["windows"] if w["target"] == "node115")
    pos = 0
    for r in windows(doc)["windows"]:
        while pos < len(intervals) and intervals[pos][1] <= r["start"]:
            pos += 1
        require(pos == len(intervals) or intervals[pos][0] >= r["end"], f"overlap at {r['start']:#x}")
    for name, data in (("bodies.bin", blob), ("records.json", encode(doc))):
        path = PACKET/name
        require(str(path) not in reg["evidence_sha256"], "existing pin")
        path.write_bytes(data)
        reg["evidence_sha256"][str(path)] = digest(data)
    Path(SHARD).write_bytes(encode(windows(doc)))
    reg["shards"].append(SHARD)
    registry.write_bytes(encode(reg))


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("objects", type=Path)
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    doc, blob = measure(args.objects)
    if args.register:
        register(doc, blob)
    else:
        require((PACKET/"records.json").read_bytes() == encode(doc), "records")
        require((PACKET/"bodies.bin").read_bytes() == blob, "source slices")
        print("All compiler slices, table checks and target comparisons reproduced.")
