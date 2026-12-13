"""Predict rust_decimal linkage from the compiler, data layout and independently identified helpers."""
import argparse
from collections import defaultdict
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
Z = runpy.run_path(str(HERE.parent / "RE-002-node115-zmij-source-link/rebuild.py"))
db = Z["db"]
require, digest = db.require, db.digest
SEED = "f432db0858df29a16f90833e0eaf449b66076f2895a1592e40d846d6366cb330"
LOCK = "5865e4d8b9bdb8995f425d6b4218bb9969ee2e6051ee2eb51da57091eae7d889"
# Earlier unplaced rows. A candidate must agree with the complete source digest.
STARTS = (0x5c42ea0, 0x5c42f90, 0x5c43c60, 0x5c442f0, 0x5c448a0, 0x5c44de0,
          0x5c44ed0, 0x5c45050, 0x5c45180, 0x5c45560, 0x5c456c0, 0x5c457a0,
          0x5c46330, 0x5c46390, 0x5c465c0, 0x5c46bb0, 0x5c46f40, 0x5c47020)


def objects(archive):
    units, extern = {}, {}
    for member in subprocess.check_output(["ar", "t", archive], text=True).splitlines():
        if not member.endswith(".rcgu.o"):
            continue
        unit = int(member.split("-cgu.")[-1].split(".")[0])
        obj = db.Object(subprocess.check_output(["ar", "p", archive, member]))
        require(unit not in units, "unit collision")
        units[unit] = obj
        for name, _, sec, offset in obj.syms:
            if name and sec and not offset:
                extern.setdefault(name, set()).add((unit, sec))
    return units, extern


def compare(args):
    db.checked(HERE.parent / "RE-002-node115-vendor-census/build1/Cargo.lock", LOCK)
    rows = {r["start"]: r for r in json.loads(db.checked(args.registry, SEED))["windows"]
            if r["target"] == "node115"}
    units, extern = objects(args.rlib)
    index = defaultdict(list)
    for unit, obj in units.items():
        for j, name in enumerate(obj.names):
            if name.startswith(".text.") and obj.data(j):
                index[digest(obj.data(j))].append((unit, j))

    node = db.checked(db.ROOT / "artifacts/node/115/hl-node", db.prior.TARGET)
    frames = {r["start"]: r for r in db.prior.fde_extents(node)[1] if r["section"] == ".text"}
    elf = ELFFile(io.BytesIO(node))
    ts, rs, ds = [elf.get_section_by_name(k) for k in (".text", ".rodata", ".data.rel.ro")]
    text, base, ro, rb = ts.data(), ts["sh_addr"], rs.data(), rs["sh_addr"]
    data, lo = ds.data(), ds["sh_addr"]
    _, _, relative = db.prior.imports(elf)
    bottom, top = db.bounds(elf, ".got")
    slots = defaultdict(list)
    for slot, value in relative.items():
        if bottom <= slot < top:
            slots[value].append(slot)

    # No measured relocation participates in finding a function or panic slot.
    selected, local = {}, {}
    for v in (*STARTS, 0x5c43970, 0x5c46ee0):
        r = rows[v]
        key = r["source"]["body_sha256"]
        (u, j), = index[key]
        require(frames[v]["end"] == r["end"] == v + len(units[u].data(j)), "FDE")
        local[u, j] = v
        if v in STARTS:
            require(key != r["target_body_sha256"], "already linked")
            selected[v] = (u, j)
    calls = {}
    for v, r in rows.items():
        if r["id"].startswith("node115-std-") and r["label"].endswith(
                ("panic_bounds_check", "panic_fmt", "panic_const_div_by_zero", "panic_const_add_overflow",
                 "panic_const_mul_overflow", "panic_const_sub_overflow", "panic_const_neg_overflow")):
            source = r["source"]
            raw = (db.ROOT / source["path"]).read_bytes()[source["offset"]:source["offset"] + source["length"]]
            require(raw == text[v-base:r["end"]-base] and digest(raw) == r["target_body_sha256"], "std helper")
            slot, = slots[v]
            calls[r["label"].split()[-1]] = (slot, v)
    prior = db.checked(HERE.parent / "RE-002-node115-zmij-source-link/linked-comparison.json",
                       "0e59c1b149e8d8929ec70874ec09db0b29df3ead10898edc39b63396fd642669")
    for h in json.loads(prior)["helpers"]["helpers"]:
        v = h["target"]
        require(slots[v] == [h["got"]] and digest(text[v-base:frames[v]["end"]-base]) == h["sha256"],
                "core overflow helper")
        calls[h["symbol"]] = h["got"], v
    ENUM = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/iter/adapters/enumerate.rs"
    locations = defaultdict(list)
    for pos, path in relative.items():
        if not (lo <= pos <= lo + len(data) - 24 and rb <= path < rb + len(ro)):
            continue
        n, line, col = struct.unpack_from("<QII", data, pos-lo+8)
        if n > 180:
            continue
        name = ro[path-rb:path-rb+n]
        if b"/z_vendor/rust_decimal/src/" in name or name == ENUM:
            locations[name.split(b"/src/")[-1], line, col].append(pos)

    def unique(fragment):
        require(ro.count(fragment) == 1, "unique literal " + fragment[:16].hex())
        return rb + ro.index(fragment)

    # Five decimal units reference the same ten-word table. Their text order
    # and independent surrounding literals fix a single row-major arrangement.
    p10 = struct.pack("<10I", *(10**i for i in range(10)))
    a = unique(units[1].data(138))
    b = unique(units[1].data(142))
    c = unique(units[2].data(43))
    d = unique(units[3].data(42))
    divide = units[5].data(64)
    e = unique(divide + units[3].data(53)) + len(divide)
    order = sorted({u for u, _ in selected.values() if p10 in
                    (units[u].data(i) for i in range(len(units[u].names)))},
                   key=lambda u: min(v for v, (owner, _) in selected.items() if owner == u))
    require(order == [1, 2, 5, 6, 7], "power users")
    edges = [b - 40, c - 40, c + 96, (e + 17 + 3) & ~3, ((e + 17 + 3) & ~3) + 40]
    require(edges[0] == (a + 25) & ~3 and edges[1] == (b + 25) & ~3 and
            d == (edges[2] + 47) & ~7, "data order")
    tables = dict(zip(order, edges))
    require(all(ro[t-rb:t-rb+40] == p10 for t in edges), "power bytes")
    # Resolve the complete jump table from its source relocations, including
    # each case addend, before admitting the LEA in round_dp_with_strategy.
    sw = units[1]
    jump = sw.data(47)
    require(jump == bytes(48), "switch template")
    relocs = sw.relocations(47)
    require([i for i, *_ in relocs] == list(range(0, 48, 4)), "all switch cases")
    cases = []
    for off, kind, (_, _, index, value), add in relocs:
        require(kind == 2 and index == 45 and value == 0, "case relocation")
        cases.append((off, local[1, index], add))
    jt = a - len(jump)
    linked = db.prior.apply_pc32(jump, jt, cases)
    require(linked == ro[jt-rb:jt-rb+48], "switch bytes")

    def owner(u, target):
        name, _, j, val = target
        require(not val, "nonzero section offset")
        if j:
            return u, j
        ref, = extern[name]
        return ref

    def bind(u, kind, target):
        name = target[0]
        if kind == 9:
            slot, va = calls[name]
            return slot, dict(role="got", method=name, target=va)
        unit, j = owner(u, target)
        obj = units[unit]
        if kind == 4:
            return local[unit, j], dict(role="call", unit=unit, section=j)
        require(kind == 2, "unsupported relocation")
        blob = obj.data(j)
        if (unit, j) == (1, 47):
            return jt, dict(role="jump-table")
        if blob == p10:
            return tables[unit], dict(role="powers", unit=unit)
        if len(blob) == 24 and obj.names[j].startswith(".data.rel.ro"):
            zero, n, line, col = struct.unpack("<QQII", blob)
            (i, typ, sym, ad), = obj.relocations(j)
            require(zero == i == 0 and typ == 1, "location pointer")
            if sym[2]:
                uu, jj = unit, sym[2]
                ad += sym[3]
            else:
                uu, jj = owner(unit, sym)
            path = units[uu].data(jj)[ad:ad+n]
            require(b"/rust_decimal-1.36.0/src/" in path or path == ENUM, "source path")
            file = path.split(b"/src/")[-1]
            choices = locations[file, line, col]
            if path == ENUM:
                first, = locations[file, 95, 17]
                next_file, = locations[b"ops/add.rs", 164, 9]
                require(unit == 6 and j in (17, 19, 21) and next_file == first + 72, "enumerate group")
                dest = first + 24 * ((j - 17) // 2)
                require(dest in choices, "enumerate location")
            else:
                dest, = choices
            return dest, dict(role="location", file=file.decode(), line=line, column=col)
        require(not obj.relocations(j) and obj.names[j].startswith(".rodata"), "literal section")
        return unique(blob), dict(role="literal", size=len(blob), sha256=digest(blob))

    plans = {}
    for v, (u, j) in selected.items():
        obj = units[u]
        fields = []
        for off, kind, target, add in obj.relocations(j):
            dest, desc = bind(u, kind, target)
            fields.append(dict(offset=off, kind=kind, addend=add, destination=dest, **desc))
        raw = obj.data(j)
        patches = [(f["offset"], f["destination"], f["addend"]) for f in fields]
        require(all(raw[k:k+4] == bytes(4) for k, *_ in patches), "empty source fields")
        predicted = db.prior.apply_pc32(raw, v, patches)
        plans[v] = raw, predicted, fields
    records, archive = [], bytearray()
    for v, (raw, predicted, fields) in plans.items():
        r = rows[v]
        u, j = selected[v]
        native = text[v-base:r["end"]-base]
        require(predicted == native and digest(native) == r["target_body_sha256"], hex(v))
        for f in fields:
            off = f["offset"]
            shifted = struct.pack("<i", f["destination"] + 8 + f["addend"] - v - off)
            require(shifted != native[off:off+4], "wrong operand")
            f["shifted_differences"] = sum(x != y for x, y in zip(shifted, native[off:off+4]))
        records.append(dict(id=r["id"], start=v, length=len(raw), dependency=r["dependency"],
                            offset=len(archive), unlinked_sha256=digest(raw), sha256=digest(native),
                            before_raw_equal_bytes=sum(a == b for a, b in zip(raw, native)),
                            unit=u, section=j, symbol=units[u].names[j][6:], fields=fields))
        archive.extend(predicted)
    report = dict(target_sha256=db.prior.TARGET, registry_sha256=SEED, lock=LOCK, records=records,
                  tables=tables, jump_table=jt, cases=cases, jump_sha256=digest(linked), code_sha256=digest(archive))
    return {"linked-comparison.json": (json.dumps(report, sort_keys=True, indent=2) + "\n").encode(),
            "linked-code.bin": bytes(archive), "jump-table.bin": linked}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rlib", type=Path)
    parser.add_argument("registry", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, "replay " + name)
        print(digest(data), name)
