"""RE-001 #3906 and RE-002 #11364. Trace the lazy critical-message state on #115."""
import argparse
from collections import Counter
import csv
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct

import capstone as cs

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')
base = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-json-maps")/"replay.py"))
shared, uc, require, references = (base[k] for k in ("shared", "uc", "require", "references"))
INIT, LOG, COUNT, RUN = 0x150C020, 0x150C1E0, 0x1511B10, 0x1544990
ACK_DROP, IGNORE_DROP = 0x150C320, 0x150C3C0
WORKER, RETURN, SETTINGS, CONFIG = 0x154BEC0, 0x154C0C0, 0x154C2C0, 0x154C4E0
HELD, CALLBACK, SHIM = 0x154CD10, 0x15D2ED0, 0x15D8450
SCOPES = {WORKER: 0x1544990, RETURN: 0x1545390, SETTINGS: 0x1544B00, CONFIG: 0x15444D0}
ROLES = {INIT: "State10initialize", LOG: "8log_init", COUNT: "counter4init", RUN: "3run",
         WORKER: "LockId5track", RETURN: "track_admitted", SETTINGS: "track_admitted",
         CONFIG: "track_admitted", HELD: "7is_held", CALLBACK: "call_once_force", SHIM: "vtable.shim",
         ACK_DROP: "Cache$LT$alloc..string", IGNORE_DROP: "Cache$LT$alloc..vec"}
SLOTS = {**base["SLOTS"], 0x64DF9F8: (None, "bcmp"), 0x64DF4B8: (0x5C9B900, "__eprint"), 0x64DF830: (0x1680C10, "unwrap_failed"),
         0x64E01F8: (0x5BB59D0, "lock_slow"), 0x64E0510: (0x5CA0D20, "register"),
         0x64E09A8: (0x5C9D1C0, "panic_access_error"), 0x64E0A90: (0x1563D10, "occurrence"),
         0x64E0A98: (0x1689420, "Display3fmt"), 0x64E0F38: (0x5BB5650, "unlock_slow"),
         0x64E1078: (0x154C700, "LockId3new"), 0x64E1090: (0x1680BA0, "panic_already_mutably_borrowed")}
CONTROLS = {INIT: "builder", RUN: "critical-operation"}
LOCATIONS = {0x63FC1B8, 0x63FC1D0, 0x63FDDC0, 0x64011E8, 0x6401240, 0x6401258, 0x64015B8}


def plan():
    with (HERE/"plan.tsv").open() as f:
        inputs = list(csv.DictReader(f, delimiter="\t"))
    specs = {int(r["start"], 16): (int(r["bytes"]), r["model"],
             [int(x, 16) for x in r["destinations"].split(",") if x != "-"]) for r in inputs}
    require(len(inputs) == len(ROLES) and list(specs) == sorted(ROLES), "start set")
    with shared["INVENTORY"].open() as f:
        entries = {int(r["start"], 16): r for r in csv.DictReader(f, delimiter="\t")}
    for a, (n, _, _) in specs.items():
        decision = "library" if a in (ACK_DROP, IGNORE_DROP) else "foundation"
        require(entries[a]["decision"] == decision and int(entries[a]["end"], 16) == a+n, "inventory")
    return specs


def constant(group, obj, sym, add, dest):
    sec, pos = obj.place((2, sym, add+4))
    if sec == 0:
        name = obj.symbol(sym)
        (obj, sec, pos), = [(other, section, off) for other in group
                           for j, (_, _, section, off, _) in enumerate(other.syms)
                           if section and other.symbol(j) == name]
    data = obj.section(sec)
    if dest in LOCATIONS:
        kind, key, offset = obj.relocations(sec)[pos]
        _, _, src, begin, _ = obj.syms[key]
        require(kind == 1 and src, "location relocation")
        ptr, length, line, col = struct.unpack_from("<QQII", data, pos)
        path = obj.section(src)[begin+offset:begin+offset+length]
        require(ptr == 0 and len(path) == length and line and col, "location")
        return [path.decode(), line, col]
    if dest == 0x63FDDB8:
        kind, key, offset = obj.relocations(sec)[pos]
        require((kind, offset, data[pos:]) == (1, 0, bytes(8)), "TLS key")
        return [obj.symbol(key)]
    if dest == 0x63FC200:
        kind, key, offset = obj.relocations(sec)[pos]
        _, _, src, begin, _ = obj.syms[key]
        require(kind == 1 and src, "empty table")
        return [data.hex(), obj.section(src)[begin+offset:begin+offset+16].hex()]
    if dest == 0x432670:
        require(obj.section_name(sec) == ".rodata.str1.1", "format string section")
        return [data[pos:data.index(b"\0", pos)+1].hex()]
    return [data[pos:].hex()]


def extract(group, image, a, n, model, destinations):
    matches = []
    for obj in group:
        for symbols, sec, off, size in obj.functions():
            if size != n or not any(ROLES[a] in s for s in symbols):
                continue
            code, spans = obj.body(sec, off, size)
            if not uc.same_code(code, spans, image.body(a, n)):
                continue
            fields = [(p-off, k, j, add) for p, (k, j, add) in sorted(obj.relocations(sec).items())
                      if off <= p < off+n]
            names = [obj.symbol(j) for _, _, j, _ in fields]
            if a in (SETTINGS, CONFIG):
                tag = "driver..Log" if a == SETTINGS else "driver..Critical"
                if not any(tag in name for name in names):
                    continue
            require(spans == tuple((p-3, 7) if k == 22 else (p, 4) for p, k, *_ in fields), "object spans")
            values = {}
            dest = iter(destinations)
            for p, kind, j, add in fields:
                if kind == 22:
                    continue
                d = next(dest)
                if kind == 2 and d not in image.fdes:
                    values[hex(d)] = constant(group, obj, j, add, d)
            require(next(dest, None) is None, "field count")
            frame = obj.frame(sec, off)
            section, begin, end, *_ = obj._sites[sec, off]
            symbols = sorted(symbols)
            matches.append(dict(packet=HERE.name, start=a, model=model, symbol=symbols[0], aliases=symbols[1:],
                                body=code.hex(), names=names, relocations=[[p, k] for p, k, *_ in fields],
                                addends=[add for _, _, _, add in fields], data=values,
                                fde=[begin, end, len(obj.section(section))],
                                frame={k: frame[k].hex() if isinstance(frame[k], bytes) else frame[k]
                                       for k in uc.FIELDS}, record=shared["ledger"].frame_digest(frame)))
    require(len(matches) == 1, f"{a:#x} expected a single match, found {len(matches)}")
    return matches[0]


def rebuild(root, image):
    rows, controls, groups = [], [], {}
    for a, (n, model, destinations) in plan().items():
        for name in ([model, CONTROLS[a]] if a in CONTROLS else [model]):
            if name not in groups:
                groups[name] = [uc.Object(p.read_bytes()) for p in sorted((root/name).glob("driver.*.rcgu.o"))
                                if p.name.startswith(("driver.driver.", "driver.rate."))]
            row = extract(groups[name], image, a, n, name, destinations)
            (rows if name == model else controls).append(row)
    return dict(target_sha256=uc.SHA256, rows=rows, controls=controls)


def verify_data(image, address, value):
    if address in LOCATIONS:
        p = image._offset(".data.rel.ro", address)
        ptr, length, line, col = struct.unpack_from("<QQII", image.data, p)
        require(ptr == 0, "unrelocated location")
        dest = int(image.slots[address], 16)
        start = image._offset(".rodata", dest)
        linked = [image.data[start:start+length].decode(), line, col]
        require((linked == value) == (address in (0x64011E8, 0x6401240)), "location comparison")
        if address in (0x63FC1B8, 0x63FC1D0, 0x63FDDC0):
            target, row, col = {0x63FC1B8: (766, 86, 13), 0x63FC1D0: (767, 87, 13),
                                0x63FDDC0: (356, 68, 10)}[address]
            require(linked == ["base/src/crit_msg.rs", target, 19 if target == 356 else 13] and
                    value[1:] == [row, col], "critical caller")
        return linked
    if address == 0x63FDDB8:
        require(image.slots[address] == "0x154d330" and len(value) == 1 and "FnOnce" in value[0], "TLS key")
        return ["0x154d330"]
    if address in (0x63FC200, 0x63FC210):
        require(value == ([bytes(32).hex(), "ff"*16] if address == 0x63FC200 else [bytes(16).hex()]),
                "empty map constant")
        require(image.slots[0x63FC200] == "0x450150", "empty map pointer")
        pos = image._offset(".rodata", 0x450150)
        require(image.data[pos:pos+16] == b"\xff"*16, "empty map controls")
        sec = ".data.rel.ro"
    else:
        require(address in (0x432670, 0x465B7C, 0x466FE2) and len(value) == 1, "diagnostic constant")
        sec = ".rodata"
    pos = image._offset(sec, address)
    data = bytes.fromhex(value[0])
    require(data and image.data[pos:pos+len(data)] == data, "constant bytes")
    return value


def place(row, model, dest, image, md):
    a = row["start"]
    raw = bytearray.fromhex(row["body"])
    require(row["model"] == model and row["packet"] == HERE.name, "compiler source")
    symbols = [row["symbol"], *row["aliases"]]
    require(len(set(symbols)) == len(symbols) == (2 if a in (CALLBACK, SHIM) else 1), "alias count")
    require(all(ROLES[a] in s for s in symbols), "symbol role")
    begin, end, limit = row["fde"]
    require(0 <= begin < end <= limit and end-begin == 16+len(bytes.fromhex(row["frame"]["cfa"])), "FDE extent")
    linked, fields, next_dest, tls = {}, {}, iter(dest), []
    for (p, k), sym, add in zip(row["relocations"], row["names"], row["addends"], strict=True):
        require(raw[p:p+4] == bytes(4), "nonzero field")
        if k == 22:
            # x86-64 psABI, initial-exec to local-exec. The linker substitutes
            # an immediate in the same register and removes the PC-relative load.
            if a == HELD:
                source, final, offset, tag = "4c8b35", "49c7c6", -0x1180, "4HELD"
            else:
                require(a in SCOPES, "unexpected TLS")
                source, final, offset, tag = "488b05", "48c7c0", -0x488, "WORKER_THREAD_STATE"
            require(raw[p-3:p].hex() == source and tag in sym and add == -4, "TLS operand")
            before = bytes(raw)
            raw[p-3:p] = bytes.fromhex(final)
            struct.pack_into("<i", raw, p, offset)
            require(uc.relaxation_bytes(before, raw, p, k, "gottpoff-ie-le"), "TLS relaxation")
            tls.append([p, source, final, offset])
            continue
        d = next(next_dest)
        fields[p] = d
        require(add == (12 if d == 0x63FC210 else -4), "signed addend")
        if k == 9:
            target, role = SLOTS[d]
            require(role in sym, "slot role")
            if target is not None:
                require(image.slots[d] == hex(target), "slot binding")
        elif k == 4:
            require(raw[p-1] in (0xE8, 0xE9) and
                    (d == 0x63F0A50 if sym == "_Unwind_Resume" else d in image.fdes), "direct call")
            if d in (0x154F450, 0x154F890):
                tag = "driver..Log" if d == 0x154F450 else "driver..Critical"
                require(tag in sym and a == (SETTINGS if d == 0x154F450 else CONFIG), "scope destructor")
        else:
            require(k == 2, "relocation kind")
            if d in image.fdes:
                require(("destroy" if d == 0x15B6CA0 else "LimitedDisplay") in sym, "code pointer")
            else:
                require("anon." in sym, "constant symbol")
                linked[hex(d)] = verify_data(image, d, row["data"][hex(d)])
        # d includes the 16-byte subobject offset in the second empty-map load.
        origin = 0x63FC200 if d == 0x63FC210 else d
        struct.pack_into("<i", raw, p, origin+add-(a+p))
    require(next(next_dest, None) is None and linked.keys() == row["data"].keys(), "reference count")
    require(raw == image.body(a, len(raw)), "placed body")
    require(references(md, bytes(raw), a) == fields, "operand boundaries")
    return dict(placed_sha256=sha256(raw).hexdigest(), linked=linked, tls=tls)


def edges(image, md, rows, specs):
    # Three lazy prefixes, the held-lock probe and four repeated vtables.
    for slot, target in ((0x64EFEB8, INIT), (0x64EFD00, LOG), (0x64EFE48, COUNT), (0x64DFFE0, HELD)):
        require(image.slots[slot] == hex(target), "initializer slot")
    for table in range(0x6401148, 0x64011C1, 40):
        pos = image._offset(".data.rel.ro", table)
        require(struct.unpack_from("<QQQ", image.data, pos) == (0, 8, 8), "vtable header")
        require(image.slots[table+24] == hex(SHIM) and image.slots[table+32] == hex(CALLBACK), "Once slots")
    require(image.slots[0x64DF9F0] == "0x5c87d50" and image.body(0x5C87E44, 3) == b"\xff\x50\x20",
            "Once dispatch")
    callers = ((0x14C2A40, 0x14C2B1D, SETTINGS), (0x14C2B50, 0x14C2C18, CONFIG),
               (0x150B310, 0x150B63F, RETURN), (0x150B310, 0x150B81C, WORKER),
               (WORKER, 0x154C04F, RUN), (WORKER, 0x154C066, RUN),
               (RUN, 0x1544A59, 0x1509B70), (0x1509B70, 0x150A5CC, 0x1549950))
    for parent, pc, target in callers:
        require(parent <= pc <= parent+image.frame(parent)["range"]-5, "caller extent")
        ops = list(md.disasm_lite(image.body(parent, pc+5-parent), parent))
        require(ops[-1] == (pc, 5, "call", hex(target)), "caller edge")
    for a, action in SCOPES.items():
        dest = specs[a][2]
        require(dest.count(action) == dest.count(0x156F3B0) == 2, "scope transfers")
    require(rows[INIT]["fde"][1:] == [rows[RUN]["fde"][0], rows[RUN]["fde"][2]], "adjacent frames")
    for a in (ACK_DROP, IGNORE_DROP):
        require(rows[INIT]["names"][specs[INIT][2].index(a)] == rows[a]["symbol"], "tracker cleanup")
    ops = {pc-RUN: (m, t) for pc, _, m, t in md.disasm_lite(image.body(RUN, specs[RUN][0]), RUN)}
    expected = {0x16: ("mov", "r13, qword ptr [rsi + 0x30]"),
                0x22: ("lock cmpxchg", "byte ptr [r13 + 0x48], cl"),
                0x34: ("cmp", "rax, qword ptr [r13 + 0x50]"), 0x38: ("jno", hex(RUN+0x56)),
                0x3F: ("call", "qword ptr [r13]"), 0x48: ("mov", "edx, 0x198"),
                0x56: ("mov", "rax, qword ptr [r15 + 0x10]"), 0x5D: ("mov", "sil, 1"),
                0x62: ("jne", hex(RUN+0x6B)), 0xB3: ("movzx", "r8d, al"), 0xB7: ("movzx", "r9d, sil"),
                0x141: ("lock cmpxchg", "byte ptr [rbx], cl"), 0x14A: ("call", "0x63f0a50")}
    require(all(ops[p] == op for p, op in expected.items()), "lock or flag forwarding")
    return [[hex(x) for x in triple] for triple in callers]


def compare(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "target digest")
    specs = plan()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    base["imports"](image)
    base["base"]["imports"](image)
    ledger = shared["check"](doc["rows"], image, {a: n for a, (n, _, _) in specs.items()})
    rows = {r["start"]: r for r in doc["rows"]}
    require(Counter(k for r in rows.values() for _, k in r["relocations"]) == {9: 55, 4: 46, 2: 43, 22: 6},
            "field counts")
    result = {hex(a): place(r, *specs[a][1:], image, md) for a, r in rows.items()}
    require([c["start"] for c in doc["controls"]] == list(CONTROLS), "control set")
    for control in doc["controls"]:
        a = control["start"]
        best = rows[a]
        old = place(control, CONTROLS[a], specs[a][2], image, md)
        require(old == result[hex(a)] and control["body"] == best["body"], "control code")
        require(control["frame"] == dict(best["frame"], cfa=best["frame"]["cfa"]+"00000000"),
                "control padding")
        require(control["fde"][1] == control["fde"][2] and
                shared["ledger"].frame_digest(shared["decode"](control["frame"])) == control["record"],
                "control record")
    return dict(functions=result, calls=edges(image, md, rows, specs)), ledger


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.objects, "writing needs compiler objects")
    image = uc.load_target()
    records = HERE/"records.json"
    doc = rebuild(args.objects, image) if args.objects else json.loads(records.read_bytes())
    summary, ledger = compare(doc, image)
    for path, data in ((records, json.dumps(doc, indent=2)+"\n"),
                       (HERE/"placements.json", json.dumps(summary, indent=2)+"\n"),
                       (HERE/"results.tsv", ledger)):
        if args.write:
            path.write_bytes(data.encode())
        require(path.read_bytes() == data.encode(), path.name)
    print("Linux x86-64 node #115", uc.SHA256)
    print("Recompiled objects" if args.objects else "Saved records", "match this packet.")
    for row in doc["rows"]:
        print(hex(row["start"]), row["model"], row["frame"]["range"], "bytes, unwind equal,",
              len(row["relocations"]), "fields")
    print("13 complete symbols, 4085 placed bytes, 150 fields including six TLS relaxations.")
    print("11 Foundation verdicts. Two library drops. Two separate builds have four extra CFA bytes.")


if __name__ == "__main__":
    check_manifest()
    main()
