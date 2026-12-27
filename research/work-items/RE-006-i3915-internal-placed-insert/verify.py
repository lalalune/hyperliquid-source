# SPDX-License-Identifier: MIT
"""Check complete order adapters, leaving the 3 wrapper bodies out of placement."""
import argparse
from collections import Counter
import json
import re
import struct
from pathlib import Path

from probe_insert import HERE, TWIN, DROP, WRAPPER, build, compile_objects, extract, find, need, role, sha, u
import byte_progress as bp
import unwind_registry as ur
import x86_115 as x

# Wrapper, length, holder, incoming call, two separate order drops in the
# holder, prepared-order entry and its call to the same matching engine.
PATHS = (
    (0x2D1EA60, 1013, 0x2D1D880, 0x2D1E7B0, 0x2D1E9C4, 0x2D1E9E9, 0x23E88A0, 0x23E8E90),
    (0x5187640, 1144, 0x5185700, 0x518636A, 0x51865E2, 0x5186678, 0x58FABD0, 0x58FB1EC),
    (0x5187AC0, 1144, 0x51866A0, 0x518730A, 0x5187582, 0x5187618, 0x58FE4D0, 0x58FEAEC),
)
# Names for the allocator and failure boundaries follow the peer probe.
LEAVES = {"_rjem_malloc": (0x6355830, 194), "_rjem_sdallocx": (0x635DE30, 165),
          "allocation error": (0x141E264, 21)}


def unique(values, why):
    values = list(values)
    need(len(values) == 1, why)
    return values[0]


def code_inputs(image, start):
    """Read only one complete peer FDE. Even lookahead ends at its boundary."""
    begin, end = image.exact_fde(start)
    need(all(end <= base or begin >= base + size for base, size, *_ in PATHS), "withheld wrapper")
    offset = image.offset(begin)
    data = image.blob[offset:offset + end - begin]

    def read(va, count):
        return data[va - begin:va - begin + count]

    pc, calls = begin, {}
    while pc < end:
        row = x.decode(read, pc)
        if row.op == "call":
            calls[pc] = row.target
        pc = row.next
    need(pc == end, "peer boundary")
    return calls


def routes(image, path):
    base, size, parent, first, left, right, entry, engine_site = path
    calls = code_inputs(image, parent)
    need(calls[first] == base and calls[left] == calls[right], "parent edges")
    release = calls[left]
    engine = code_inputs(image, entry)[engine_site]
    need(image.exact_fde(release) == (release, release + 62), "release extent")
    length = 18899 if size == 1013 else 15921
    need(image.exact_fde(engine) == (engine, engine + length), "engine extent")
    return {"insert": engine, "release": release}


def externals(image):
    def symbol(index):
        off = image.named[".dynsym"]["offset"] + index * 24
        pos = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", image.blob, off)[0]
        return image.blob[pos:image.blob.index(b"\0", pos)].decode()

    got = image.named[".got"]
    first = got["address"]
    entries = [(slot, kind, add, index) for slot, kind, add, index in image.relocations()
               if first <= slot < first + got["size"]]
    result = {}
    for name, (address, length) in LEAVES.items():
        need(image.exact_fde(address) == (address, address + length), name)
        result[name] = unique((s for s, k, a, i in entries if (k, a, i) == (8, address, 0)), name)
    result["memcpy"] = unique((s for s, k, a, i in entries if k == 6 and a == 0 and symbol(i) == "memcpy"),
                              "memcpy import")
    reloc = image.named[".rela.plt"]
    jumps = [struct.unpack_from("<QQq", image.blob, off) for off in
             range(reloc["offset"], reloc["offset"] + reloc["size"], 24)]
    slot = unique((s for s, info, a in jumps if info & 0xffffffff == 7 and a == 0
                   and symbol(info >> 32) == "_Unwind_Resume"), "resume import")
    plt = image.named[".plt"]
    matches = []
    for n in range(0, plt["size"], 16):
        off = plt["offset"] + n
        pc = plt["address"] + n
        if image.blob[off:off+2] == b"\xff\x25" and pc + 6 + struct.unpack_from("<i", image.blob, off+2)[0] == slot:
            matches.append(pc)
    result["_Unwind_Resume"] = unique(matches, "resume PLT")
    return result


def piece(blob, row):
    start = row["offset"]
    need(0 <= start and 0 <= row["length"] and start + row["length"] <= len(blob),
         "object extent")
    data = blob[start:start + row["length"]]
    need(len(data) == row["length"] and sha(data) == row["sha256"], "object digest")
    return data


def resolve(body, fields, address, bindings, drop=False):
    result = bytearray(body)
    counts = Counter()
    end = 0
    for r in fields:
        k = r["offset"]
        name = role(r["symbol"])
        counts[name] += 1
        direct = name in ("insert", "release", "_Unwind_Resume")
        need(r["kind"] == (4 if direct else 9) and r["width"] == 4 and r["addend"] == -4, "relocation")
        need(end <= k and k+4 <= len(body) and body[k:k+4] == bytes(4), "unplaced field")
        opcode = b"\xe8" if direct else (b"\xff\x25" if drop and k == 0x38 else b"\xff\x15")
        need(body[k-len(opcode):k] == opcode, "call form")
        struct.pack_into("<i", result, k, bindings[name] + r["addend"] - (address + k))
        end = k+4
    expected = {"_rjem_sdallocx": 2} if drop else {
        "_rjem_malloc": 2, "memcpy": 2, "_rjem_sdallocx": 4, "allocation error": 2,
        "insert": 1, "release": 2, "_Unwind_Resume": 2,
    }
    need(counts == expected, "operand roles")
    return bytes(result)


def place(image, blob, records):
    shared = externals(image)
    placed = bytearray()
    links = []
    for path in PATHS:
        base, size = path[:2]
        label = "private" if size == 1013 else "public"
        bindings = shared | routes(image, path)
        row = records[label]
        need(re.fullmatch(WRAPPER if label == "private" else "wrapper", row["symbol"]), "wrapper symbol")
        need(row["length"] == size, "wrapper length")
        release = records[label + "_drop"]
        need(re.fullmatch(DROP, release["symbol"]), "drop symbol")
        need([r["symbol"] for r in row["fields"]].count(release["symbol"]) == 2, "cleanup calls")
        placed.extend(resolve(piece(blob, row), row["fields"], base, bindings))
        links.append(bindings)
    return bytes(placed), links


def unwind(row, target):
    frame = row["unwind"].copy()
    for field in ("cie", "cfa", "lsda"):
        if frame[field] is not None:
            frame[field] = bytes.fromhex(frame[field])
    if frame["types"] is not None:
        frame["types"] = tuple(frame["types"])
    need(not u.differences(frame, target), "unwind")
    return ur.frame_digest(frame)


def check(target, blob, records, placed, links, verbose=False):
    need(set(records) == {"private", "private_drop", "public", "public_drop"},
         "record set")
    cursor = 0
    for key in ("private", "private_drop", "public", "public_drop"):
        need(records[key]["offset"] == cursor, "source offset")
        cursor += records[key]["length"]
    need(cursor == len(blob) and len(links) == 3, "input extents")
    need(len(placed) == sum(p[1] for p in PATHS), "placed length")
    start = 0
    for path, bindings in zip(PATHS, links):
        base, size = path[:2]
        label = "private" if size == 1013 else "public"
        want = target.frame(base)
        need(want["range"] == size, "FDE size")
        row = records[label]
        body = piece(blob, row)
        captured = target.body(base, size)
        stats = bp.compare(body, captured, row["fields"])
        need(stats["relocation_qualified"] and stats["relocation_bytes"] == 60, "fixed code")
        need(placed[start:start+size] == captured, "linked bytes")
        ident = unwind(row, want)
        drop = records[label + "_drop"]
        addr = bindings["release"]
        need(drop["length"] == target.frame(addr)["range"] == 62, "drop extent")
        need(resolve(piece(blob, drop), drop["fields"], addr, bindings, True) == target.body(addr, 62),
             "release body")
        unwind(drop, target.frame(addr))
        if verbose:
            print(f"{base:#x} size {size} unplaced {stats['raw_equal_bytes']} fixed {size-60} "
                  f"placed {size} unwind {ident} LSDA {len(want['lsda'])} sites {len(want['sites'])}")
            print(f"  caller {path[2]:#x} via {path[3]:#x}, engine {bindings['insert']:#x} "
                  f"via {path[-1]:#x}, drop {addr:#x} via {path[4]:#x} and {path[5]:#x}")
            for r in row["fields"]:
                name = role(r["symbol"])
                print(f"  +{r['offset']:#05x} kind {r['kind']} {name} -> {bindings[name]:#x}")
        start += size


def controls(target, blob, records, placed, links):
    for path, bindings in zip(PATHS, links):
        base, size = path[:2]
        row = records["private" if size == 1013 else "public"]
        body = piece(blob, row)
        captured = target.body(base, size)
        # Recompute each displacement from a wrong destination, holding all
        # other addresses fixed. Only the fields of that symbol may change.
        for key in bindings:
            altered = bindings.copy()
            altered[key] += 1
            wrong = resolve(body, row["fields"], base, altered)
            changes = {k for k, (a, b) in enumerate(zip(wrong, captured)) if a != b}
            sites = {r["offset"] for r in row["fields"] if role(r["symbol"]) == key}
            need(sites and sites <= changes <= {i+j for i in sites for j in range(4)}, "operand control")
        for r in row["fields"]:
            changed = bytearray(body)
            changed[r["offset"]] = 1
            try:
                resolve(changed, row["fields"], base, bindings)
            except ValueError as error:
                need(str(error) == "unplaced field", "field control")
            else:
                raise ValueError("nonzero compiler field accepted")
        for k in ("cfa", "lsda"):
            raw = bytes.fromhex(row["unwind"][k])
            for pos in range(len(raw)):
                edited = bytearray(raw)
                edited[pos] ^= 1
                try:
                    unwind(dict(row, unwind=dict(row["unwind"], **{k: edited.hex()})), target.frame(base))
                except ValueError as error:
                    need(str(error) == "unwind", "frame control")
                else:
                    raise ValueError("unwind corruption accepted")
    for k in (0, 1012, 1013, 2157, len(placed)-1):
        bad = bytearray(placed)
        bad[k] ^= 1
        try:
            check(target, blob, records, bad, links)
        except ValueError as error:
            need(str(error) == "linked bytes", "fixed byte control")
        else:
            raise ValueError("opcode corruption accepted")
    print("rejected 21 binding shifts, 45 nonzero fields, 5 fixed-byte flips and all CFA/LSDA byte changes")


def variants(blob, records):
    for private, units, narrow, expected in [
        (True, 1, True, 1015), (False, 2, True, 1030), (True, 2, False, 1013),
    ]:
        objects = compile_objects(private, units, narrow)
        _, _, _, _, size = hit = find(objects, WRAPPER if private else "wrapper")
        need(size == expected, "build control")
        if size == 1013:
            other, _ = extract(hit)
            need(other == piece(blob, records["private"]), "None carrier changed code")
        print("private", private, "units", units, "u32", narrow, "extent", size)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--write", action="store_true")
    action.add_argument("--rebuild", action="store_true")
    parser.add_argument("--controls", action="store_true")
    args = parser.parse_args()
    binary = HERE / "objects.bin"
    data = HERE / "records.json"
    linked = HERE / "placed.bin"
    if args.write or args.rebuild:
        blob, records = build()
    else:
        blob = binary.read_bytes()
        records = json.loads(data.read_text())
    # Derive all 45 operands from other FDEs and dynamic linkage first.
    target = u.load_target()
    placed, links = place(x.Image(target.data), blob, records)
    check(target, blob, records, placed, links, verbose=True)
    if args.controls:
        controls(target, blob, records, placed, links)
        if args.write or args.rebuild:
            variants(blob, records)
    if args.write:
        binary.write_bytes(blob)
        data.write_text(json.dumps(records, indent=2) + "\n")
        linked.write_bytes(placed)
    need(binary.read_bytes() == blob and json.loads(data.read_text()) == json.loads(json.dumps(records)),
         "compiled inputs differ")
    need(linked.read_bytes() == placed, "stored placement differs")


if __name__ == "__main__":
    main()
