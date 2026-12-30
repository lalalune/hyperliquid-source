"""Verify a complete serde_json L1VoteStakes reader, both callers and the old control."""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR = "RE-008-staking-vote-stakes-json"
START, END, PARENT = 0x1F9AD20, 0x1F9BA38, 0x1F83EB0


def check(test, detail):
    if not test:
        raise ValueError(detail)


def digest(data):
    return sha256(data).hexdigest()


def role(name):
    # Ignore v0 crate disambiguators and LLVM import suffixes for role names only.
    return re.sub(r"Cs[A-Za-z0-9]+_", "Cs_", re.sub(r"\.llvm\.\d+$", "", name))


def replay(root, out):
    sys.path.insert(0, str(root/"tools"))
    from byte_progress import compare
    from fde_extents import fde_extents
    items = root/"research/work-items"
    api = runpy.run_path(str(items/"RE-001-node115-lock-name/rebuild.py"))
    image = (root/"artifacts/node/115/hl-node").read_bytes()
    prior = json.loads((items/PRIOR/"census.json").read_text(encoding="utf-8"))
    record, = prior["records"]
    check(digest(image) == prior["target_sha256"] == NODE, "target")
    old = (items/PRIOR/"bodies.bin").read_bytes()
    check(digest(old) == record["source_body_sha256"], "old object")
    frames = {r["start"]: r for r in fde_extents(image)[1] if r["section"] == ".text"}
    dyn = api["PREV"]["relative_relocations"](image)
    imports = api["LIFE"]["dynamic_symbols"](image)
    check(frames[START]["end"] == END and frames[START]["fde"] == 0x10C7E78, "FDE")

    def read(pc, n):
        return api["read_va"](image, pc, n)

    def body(pc):
        return read(pc, frames[pc]["end"] - pc)

    def elf(file):
        return api["Object"](file.read_bytes())

    def selected(sym):
        return sym[1] == 2 and sym[4] and role(sym[0]) == role(record["symbol"])

    def reader(obj):
        sym, = [s for s in obj.syms if selected(s)]
        data = obj.symbol_bytes(sym)
        check(sym[3] == 0 and data == obj.section(sym[2]), "whole reader")
        return sym, data, sorted(obj.rels(sym[2]))

    ctl = elf(out/"control.o")
    obj = elf(out/"candidate.o")
    symbol, code, refs = reader(obj)
    _, baseline, ctlrefs = reader(ctl)
    check(baseline == old and len(old) == 3386 and len(code) == END-START, "extent/control")
    target = body(START)
    check(digest(target) == record["target_body_sha256"], "target body")
    report = (out/"lifetime.log").read_text(encoding="utf-8").strip()
    check(report == "blocks 182, start 1, ends 2, geps 2, outputs 1, loads 2, copies 1", "proof")
    calls = [0x1F8430B, 0x1F849A9]
    check(len(body(PARENT)) == 6241 and digest(body(PARENT)) == record["caller"]["target_sha256"], "caller")
    for pc in calls:
        insn = read(pc, 5)
        check(insn[0] == 232 and pc+5+struct.unpack_from("<i", insn, 1)[0] == START, "caller edge")

    # Collect symbols in the unmodified profile, including imported helper definitions.
    source = defaultdict(list)
    names = {api["name"](obj, r) for _, _, _, r in refs}
    originals = []
    caller = []
    for path in sorted((out/"x86_64-unknown-linux-gnu/release/deps").glob("alt_state_decode_bin-*.rcgu.o")):
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        origin = api["Object"](raw)
        for sym in origin.syms:
            name, kind, sec, _, size = sym
            if not name or not sec or not size or kind not in (1, 2):
                continue
            if selected(sym):
                originals.append(reader(origin))
            if size == 6241 and "13ActionTracker" in name and "7StrRead" in name:
                caller.append((origin, sym))
            if name in names:
                source[name].append(origin.symbol_bytes(sym))
    (base, compiler_body, basefields), = originals
    check(compiler_body == old and base[0] == symbol[0], "cargo object")
    (outer, outer_sym), = caller
    caller_edges = [PARENT+i-1 for i, k, a, t in outer.rels(outer_sym[2])
                    if k == 4 and a == -4 and api["name"](outer, t) == base[0]]
    check(caller_edges == calls and digest(outer.symbol_bytes(outer_sym)) ==
          record["caller"]["source_sha256"], "caller object")

    def validate_helper(pc, name):
        pinned = record["helpers"][hex(pc)]
        candidate, = set(source[name])
        check(digest(candidate) == pinned["source_sha256"] and digest(body(pc)) == pinned["target_sha256"],
              ("helper body", hex(pc)))
        qualified = (len(candidate) == len(body(pc)) and
                     compare(candidate, body(pc), pinned["fields"])["relocation_qualified"])
        check(qualified == pinned["qualified"], ("helper control", hex(pc)))
        return dict(start=pc, source_length=len(candidate), target_length=len(body(pc)),
                    source_sha256=digest(candidate), qualified=qualified)

    def data_object(t, pc):
        if not t[2]:
            local, = set(source[t[0]])
            check(len(local) > 0 and local == read(pc, len(local)), ("message", hex(pc)))
            return dict(kind="literal", value=local.hex())
        local = obj.section(t[2])
        edges = list(obj.rels(t[2]))
        if pc in (0x5D3F42, 0x5D3F45):
            check(not edges and local == read(pc, 3) and local in (b"vas", b"qsf"), "key")
            return dict(kind="key", text=local.decode())
        (pos, k, a, pointed), = edges
        check(k == 1 and a == 0 and pc+pos in dyn and local[pos:pos+8] == bytes(8), "data reference")
        pointer = dyn[pc+pos]
        if pc == 0x6422088:
            value = obj.section(pointed[2])
            check(pos == 0 and local == read(pc, 16) and value == read(pointer, len(value))
                  and value == b"struct L1VoteStakes with 2 elements", "sequence descriptor")
            return dict(kind="descriptor", pointer=pointer, text=value.decode())
        if pc in (0x6420058, 0x6427110):
            check(pos == 24 and local == read(pc, 32) and pointer in frames, "formatter table")
            return dict(kind="vtable", pointer=pointer, header=local.hex())
        check(pos == 0 and len(local) == 24, "location")
        length, line, col = struct.unpack("<QII", local[8:])
        size, dstline, dstcol = struct.unpack("<QII", read(pc+8, 16))
        filename = "read.rs" if pc == 0x64229E8 else "de.rs"
        path = obj.section(pointed[2])
        check(path[:length].endswith(("/src/"+filename).encode())
              and read(pointer, size).endswith(("/serde_json/src/"+filename).encode()), "source file")
        check((line, col, dstline, dstcol) in ((597, 9, 570, 9), (1849, 17, 1849, 17),
                                               (1838, 17, 1838, 17)), "source coordinates")
        return dict(kind="location", pointer=pointer, file=filename, source_line=line,
                    target_line=dstline, column=col, exact=False)

    fields, operands, assignments, helpers, data = [], [], {}, {}, {}
    linked = bytearray(code)
    rows = record["operands"]
    check(len(rows) == len(refs) == len(ctlrefs) == len(basefields) == 79, "reference count")
    for row, current, previous, cargo in zip(rows, refs, ctlrefs, basefields):
        off, k, a, t = current
        name = api["name"](obj, t)
        oldpos, oldkind = row["source_field"], row["kind"]
        check(previous[:3] == (oldpos, k, a) and cargo[:3] == (oldpos, oldkind, a)
              and off == row["target_field"] and a == row["addend"] == -4
              and (k, oldkind) in ((2, 2), (4, 4), (41, 9)), "ELF relocation")
        check(code[off:off+4] == bytes(4) and api["name"](ctl, previous[3]) == name, "unchanged role")
        if name.startswith("_R") or k != 2:
            check(role(name) == role(row["symbol"]), ("name", name))
        pc = int(row["destination"], 16)
        check(assignments.setdefault(name, pc) == pc, "conflicting placement")
        if k == 41:
            check(dyn[pc] == int(row["pointee"], 16) and dyn[pc] in frames, "GOT")
        elif hex(pc) in record["helpers"]:
            if pc not in helpers:
                helpers[pc] = validate_helper(pc, name)
        elif k == 4:
            slot = pc+6+struct.unpack("<i", read(pc+2, 4))[0]
            check(read(pc, 2) == b"\xff\x25" and imports[slot] == name == "_Unwind_Resume", "PLT")
        elif pc not in data:
            data[pc] = data_object(t, pc)
        struct.pack_into("<i", linked, off, pc+a-START-off)
        fields.append(dict(offset=off, kind=k, addend=a, width=4))
        operands.append(dict(offset=off, role=row["symbol"], address=pc))
    check(len(assignments) == 33 and len(helpers) == 17 and len(data) == 10, "role totals")
    check(linked == target, "full placement")
    comparison = compare(code, target, fields)
    check(comparison["relocation_qualified"] and not comparison["raw_equal"], "comparison")
    for j, field in enumerate(fields):
        check(not compare(code, target, fields[:j]+fields[j+1:])["relocation_qualified"], "omission")
        wrong = bytearray(linked)
        wrong[field["offset"]] ^= 1
        check(wrong != target, "shifted destination")
    protected = {q for f in fields for q in range(f["offset"], f["offset"]+4)}
    for i in set(range(len(code)))-protected:
        bad = bytearray(code)
        bad[i] ^= 1
        check(not compare(bad, target, fields)["relocation_qualified"], "damaged code")
    cfi = api["LIFE"]["program_frames"](image, frames[START], obj, symbol)
    c, d = (bytes.fromhex(cfi[k]) for k in ("source_cie", "target_cie"))
    check(c == d[:19]+bytes(4)+d[23:], "CIE personality field")
    eh = obj.by_name[".eh_frame"]
    ehrefs = list(obj.rels(eh))
    fde, = [i for i, k, a, t in ehrefs if k == 2 and a == 0 and t[2] == symbol[2]]
    (offset, sec), = [(a, t[2]) for i, k, a, t in ehrefs if i == fde+9 and k == 2]
    check(sec == obj.by_name[".gcc_except_table"], "exception section")
    lsda = obj.section(sec)[offset:offset+228]
    check(lsda == read(frames[START]["lsda"], 228) == bytes.fromhex(record["unwind"]["captured"]), "LSDA")
    peer_starts = [pc for pc, f in frames.items() if f["end"]-pc == len(code)]
    hits = [pc for pc in peer_starts if compare(code, body(pc), fields)["relocation_qualified"]]
    check(hits == [START], "whole FDE census")
    return code, dict(target=NODE, start=START, end=END, source_sha256=digest(code),
                      target_body_sha256=digest(target), caller=PARENT, calls=calls,
                      control_sha256=digest(old), lifetime=report, same_length=len(peer_starts), hits=hits,
                      comparison=comparison, relocations=fields, placements=operands,
                      placed_sha256=digest(linked), helpers=list(helpers.values()), data=data, cfi=cfi,
                      lsda=lsda.hex(), negatives=dict(omissions=len(fields), bad_placements=len(fields),
                                                       flipped_nonfields=len(code)-len(protected)))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("build", type=Path)
    p.add_argument("--root", type=Path, default=HERE.parents[2])
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    code, row = replay(args.root.resolve(), args.build.resolve())
    for name, data in [("bodies.bin", code), ("records.json", (json.dumps(row, indent=2)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, name+" drift")
        print(name, digest(data))
    result = row["comparison"]
    print("node", NODE, "FDE", hex(START), "same length candidates", row["same_length"])
    print("raw", result["raw_equal_bytes"], "/", len(code), "outside fields",
          result["equal_non_relocation_bytes"], "/", result["non_relocation_bytes"],
          "placed", len(code), "LSDA", len(row["lsda"])//2)
    print("controls", row["negatives"])
    print("open helpers", [hex(h["start"]) for h in row["helpers"] if not h["qualified"]])
