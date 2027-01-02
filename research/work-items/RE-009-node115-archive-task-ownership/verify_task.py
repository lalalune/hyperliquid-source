"""Bind archive task cell cleanup and range output to the two spawned tasks."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-archive-joins"))
from verify_join import (FREE, Image, Object, PANIC, SHA256, SLOW, UNWIND, at, compare,
                         destination, import_name, load_image, relative, require, sha, signed)

POINT, RANGE = 0x2b3ddb0, 0x2b3daa0
READER, SINGLE, MANY = 0x2ac5080, 0x2ab7290, 0x2ab6390
ONE_STAGE, VEC_STAGE, CORE_STAGE = 0x2ab3c40, 0x2ab3a40, 0x2ab3bf0
OUTPUT, RESULT, POLL = 0x2b16880, 0x2aa2690, 0x2a99020
TASKS = {
    POINT: (0x6449510, (0x2b2be60, 0x2b2d620, 0x2b2cf40, 0x2b16f30, 0x2b1cbc0,
                        0x2b182b0, 0x2b2ea10), 0x420, SINGLE, 0xc1, 0x286, 0x2c8),
    RANGE: (0x64494c0, (0x2b230d0, 0x2b2d620, 0x2b2d530, OUTPUT, 0x2b183b0,
                        0x2b177b0, 0x2b2eef0), 0x78, MANY, 0xca, 0x29e, 0x2e0),
}
RAW = ("4poll", "8schedule", "7dealloc", "15try_read_output", "21drop_join_handle_slow",
       "17drop_abort_handle", "8shutdown")
PC = (0x64dfdc0, 0x5ce8580, "9drop_slow")
TRAILER = (0x2ab8fe0, None, "core..Trailer")
ROW = (0x230e6e0, None, "EvmArchive")
RES = (RESULT, None, "JoinError")
ONE = (ONE_STAGE, None, "core..Stage")
EDGES = {
    READER: {20: FREE, 44: SLOW},
    SINGLE: {28: PC, 37: ONE, 100: PC, 120: ONE, 128: PANIC, 165: PC, 173: PANIC,
             191: TRAILER, 199: UNWIND, 205: PANIC},
    MANY: {28: PC, 66: FREE, 86: SLOW, 97: RES, 160: PC,
           180: (CORE_STAGE, None, "core..CoreStage"), 188: PANIC, 203: TRAILER,
           211: PANIC, 248: PC, 256: UNWIND, 262: PANIC},
    OUTPUT: {19: (0x64dfe80, 0x5cdb250, "can_read_output"), 110: RES,
             141: (0x6068d2, "data", "anon."), 148: (0x644a460, "data", "anon."),
             159: (0x64df6b8, 0x1680e80, "panic_fmt"), 188: UNWIND,
             208: (VEC_STAGE, None, "core..Stage"), 216: UNWIND, 222: PANIC},
    ONE_STAGE: {99: FREE, 131: FREE, 159: SLOW, 179: (0x2a978d0, None, "ReaderError"),
                224: FREE, 232: UNWIND},
    CORE_STAGE: {40: FREE, 64: SLOW, 76: RES},
    VEC_STAGE: {18: RES, 50: FREE, 74: SLOW},
    POLL: {65: ROW, 107: FREE, 160: ROW, 188: FREE, 196: UNWIND, 202: PANIC},
    RESULT: {129: ROW, 176: FREE, 256: ROW, 289: FREE, 297: UNWIND, 303: PANIC},
}
ROLES = {
    READER: ("BlockReader release from spawn", "reader..BlockReader"),
    SINGLE: ("Point task cell release", "async_reader..block$"),
    MANY: ("Range task cell release", "async_reader..range_query_inclusive"),
    OUTPUT: ("Range task take output", "15try_read_output"),
    ONE_STAGE: ("Point task stage release", "async_reader..block$"),
    CORE_STAGE: ("Range task core stage release", "async_reader..range_query_inclusive"),
    VEC_STAGE: ("Range task stage release", "async_reader..range_query_inclusive"),
    POLL: ("Range poll vector release", "poll..Poll"),
    RESULT: ("Range worker result release", "JoinError"),
}


def extent(image, start):
    return at(image, start, image.exact_fde(start)[1]-start)


def vtable(image, address):
    fields = [image.relative()[address+i] for i in range(0, 56, 8)]
    offsets = struct.unpack("<QQQ", at(image, address+56, 24))
    return tuple(fields), offsets


def require_table(entries, offsets, expected, shape):
    require(entries == expected and offsets == shape, "task table")


def table_controls(entries, shape):
    for i in range(10):
        changed = list(entries+shape)
        changed[i] ^= 1
        try:
            require_table(tuple(changed[:7]), tuple(changed[7:]), entries, shape)
        except ValueError:
            continue
        raise ValueError(f"changed task table field {i}")


def path_record(image, addr, target):
    size, row, col = struct.unpack("<QII", at(image, addr+8, 16))
    path = at(image, image.relative()[addr], size)
    require(path.endswith(b"/src/runtime/task/core.rs"), "source path")
    require((row, col) == ((427, 22) if target else (422, 22)), "panic location")
    return [row, col]


def locate(node, linked, names, dis):
    # Do not choose a same-sized destructor by name. Follow each live
    # spawn, raw table and jump into Harness and Core instead.
    def named(va, part):
        require(any(part in s for s in names[va]), f"{part} at {va:#x}")
        return va

    def jump(va, part):
        require(len(extent(linked, va)) == 5, "raw forwarder")
        return named(relative(linked, va, b"\xe9"), part)

    def call(va, off, part):
        return named(relative(linked, va+off, b"\xe8"), part)

    selected, receipts = {}, []
    for start, (table, entries, trail, cell, lea, reader, drop) in TASKS.items():
        shape = (trail, 32, 48)
        require_table(*vtable(node, table), entries, shape)
        table_controls(entries, shape)
        require(at(node, start+lea, 3) == b"\x48\x8d\x35" and
                destination(node, start, lea+3) == table, "spawn table")
        require(relative(node, start+reader, b"\xe8") == READER and
                relative(node, start+drop, b"\xe8") == cell, "spawn cleanup")
        hits = []
        for va, group in names.items():
            if not any("4pool14spawn_blocking17h" in name for name in group):
                continue
            code = extent(linked, va)
            if len(code) != len(extent(node, start))-27:
                continue
            for op in dis.disasm(code, va):
                if op.mnemonic != "lea" or "rip" not in op.op_str:
                    continue
                ref = op.address+op.size+op.disp
                if ref in linked.relative() and vtable(linked, ref)[1] == shape:
                    hits.append((va, ref, op.address-va))
        (spawn, ptr, site), = hits
        methods, offsets = vtable(linked, ptr)
        for method, suffix in zip(methods, RAW, strict=True):
            named(method, "task3raw"+suffix)
        addr = call(spawn, reader-27, "reader..BlockReader")
        require(selected.setdefault(READER, addr) == addr, "shared reader")
        selected[cell] = call(spawn, drop-27, "core..Cell")
        for method in entries:
            node.exact_fde(method)
        # The last task pointer is followed by trailer, scheduler and id
        # offsets. The two cleanup routines agree on the trailer offset.
        cell_code = extent(node, cell)
        require(b"\x48\x83\xc3\x78" in cell_code if cell == MANY else
                b"\x48\x81\xc3\x20\x04\x00\x00" in cell_code, "cell trailer")
        receipts.append(dict(start=start, table=table, target_entries=entries, offsets=offsets,
                             lea=lea, source_lea=site, reader=reader, cell=drop,
                             target_hex=extent(node, start).hex(), linked_hex=extent(linked, spawn).hex(),
                             raw_sizes=[len(extent(linked, v)) for v in methods]))
        if start == RANGE:
            selected[OUTPUT] = jump(methods[3], "15try_read_output")
            harness = jump(methods[0], "4poll")
            core = call(harness, 0xc0, "4core17Core")
            selected[POLL] = call(core, 0x11b, "poll..Poll")
    for site, dest in [(0x2a1934e, POINT), (0x2a0afd5, RANGE),
                       (0x2a0affa, 0x2e4a980), (0x2a1936f, 0x2e4b3d0),
                       (0x2b2c078, 0x2698f40), (0x2b2c1a7, ONE_STAGE),
                       (0x2b23327, 0x2698000), (0x2b2361a, POLL)]:
        require(relative(node, site, b"\xe8") == dest, f"caller {site:#x}")
    for site in (0x2e4b46d, 0x2e4aa1a):
        require(at(node, site, 3) == b"\xff\x50\x18", "output slot")
    return selected, receipts


def compare_task(start, raw, code, masks):
    result = compare(code, raw, masks)
    require(result["relocation_qualified"], "instructions")
    for off, (dest, _, _) in EDGES[start].items():
        require(start+off+4+signed(raw, off) == dest, "operand")
    return result


def verify(binary):
    node = load_image()
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True
    linked = Image(binary.read_bytes())
    names = {}
    for line in subprocess.check_output(["nm", "-S", binary], text=True).splitlines():
        if len(line.split()) == 4:
            a, size, _, name = line.split()
            names.setdefault(int(a, 16), {})[name] = int(size, 16)
    selected, spawns = locate(node, linked, names, dis)
    deps = binary.parent/"deps"
    stem, = [f.name for f in sorted(deps.glob("block_join-*")) if f.samefile(binary)]
    objects = {}
    for f in sorted(deps.glob(stem+".block_join.*.o")):
        blob = f.read_bytes()
        if not blob.startswith(b"\x7fELF"):
            continue
        obj = Object(blob)
        for sec, (name, code, fields) in obj.functions.items():
            objects.setdefault(name, []).append((obj, sec))
    def available(obj, sec, va):
        # A local FUNC can have the same symbol and extent in several
        # codegen units. Select by the linked callee at each actual edge.
        for off, kind, _, (label, _, _) in obj.edges(sec):
            if kind == 2 or label == "_Unwind_Resume":
                continue
            addr = destination(linked, va, off)
            if kind == 9:
                addr = linked.relative().get(addr)
            if label.removeprefix(".text.") not in names.get(addr, {}):
                return False
        return True

    copies = set()
    bodies, rows = bytearray(), []
    for start in [*EDGES, RESULT]:
        expected = EDGES[start]
        role, tag = ROLES[start]
        va = selected[start]
        second = start == RESULT and rows[-1]["start"] == RESULT
        if second:
            va, = copies - {va}
        raw = extent(node, start)
        live = extent(linked, va)
        require(len(live) == len(raw), f"live extent {start:#x}")
        candidates = [(obj, sec) for name, size in names[va].items()
                      if tag in name and size == len(raw)
                      for obj, sec in objects.get(name, ())
                      if len(obj.functions[sec][1]) == size and available(obj, sec, va)]
        require(candidates, f"no object {start:#x}")
        (obj, sec), *rest = candidates
        symbol, code, fields = obj.functions[sec]
        require(all(other.functions[key] == obj.functions[sec] and
                    list(other.edges(key)) == list(obj.edges(sec)) for other, key in rest), "alias")
        require(code == obj.data[sec] and [o for o, _, _ in fields] == list(expected), "fields")
        masks = [dict(offset=o, kind=k, addend=a) for o, k, a in fields]
        require(compare(code, live, masks)["relocation_qualified"], "linked body")
        ins = list(dis.disasm(raw, start))
        require(sum(i.size for i in ins) == len(raw), "decode")
        refs = []
        for field, edge in zip(fields, obj.edges(sec), strict=True):
            o, k, add, (label, _, _) = edge
            dest, resolved, typ = expected[o]
            kind = 2 if resolved == "data" else 4 if resolved is None else 9
            require((o, k, add) == field == (o, kind, -4) and code[o:o+4] == bytes(4)
                    and typ in label, f"binding {start:#x}+{o} {label}")
            op, = [i for i in ins if i.address+i.size == start+o+4]
            require((op.imm_size if k == 4 else op.disp_size) == 4, "operand size")
            ld = destination(linked, va, o)
            ref = dict(offset=o, destination=dest, resolved=resolved, symbol=label)
            if resolved == "data":
                if dest == 0x6068d2:
                    text = b"JoinHandle polled after completion"
                    require(at(node, dest, len(text)) == text == at(linked, ld, len(text)), "diagnostic")
                else:
                    ref["target_location"] = path_record(node, dest, True)
                    ref["source_location"] = path_record(linked, ld, False)
            elif dest == UNWIND[0]:
                for img, stub in ((linked, ld), (node, dest)):
                    require(import_name(img, relative(img, stub, b"\xff\x25"), True) == typ, "PLT")
            else:
                if resolved is not None:
                    require(node.relative()[dest] == resolved, "GOT")
                    ld = linked.relative()[ld]
                name = label.removeprefix(".text.")
                require(name in names[ld], f"callee {name} at {ld:#x}")
                if dest in EDGES:
                    if dest == RESULT:
                        copies.add(ld)
                    other = selected.setdefault(dest, ld)
                    if other != ld:
                        require(dest == RESULT, "different callees")
                        # Two CGUs instantiate the same vector result destructor.
                        ref["second_result"] = True
                if dest in (0x230e6e0, 0x2a978d0):
                    ref["target_size"] = len(extent(node, dest))
                    ref["linked_size"] = len(extent(linked, ld))
                    require(ref["target_size"] != ref["linked_size"], "reassess extra helper")
            refs.append(ref)
        comparison = compare_task(start, raw, code, masks)
        for j in range(len(raw)):
            changed = bytearray(raw)
            changed[j] ^= 1
            try:
                compare_task(start, changed, code, masks)
            except ValueError:
                continue
            raise ValueError(f"accepted {start+j:#x}")
        if second:
            require(rows[-1]["source_body_sha256"] == sha(code) and rows[-1]["relocations"] == masks,
                    "shared result cleanup")
            rows[-1]["second_copy"] = dict(symbol=symbol, references=refs)
            continue
        rows.append(dict(start=start, end=start+len(raw), role=role, symbol=symbol,
                         target_hex=raw.hex(), target_body_sha256=sha(raw),
                         source_offset=len(bodies), source_body_sha256=sha(code),
                         relocations=masks, references=refs, comparison=comparison))
        bodies.extend(code)
    return dict(target_sha256=SHA256, records=rows, spawns=spawns), bodies.hex()+"\n"


if __name__ == "__main__":
    from replay import verify_export
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, text = verify(args.binary)
    for filename, value in (("records.json", json.dumps(report, indent=2)+"\n"), ("rebuilt.hex", text)):
        path = HERE/filename
        if args.write:
            path.write_text(value)
        verify_export(path, value)
    print(SHA256, "Capstone", cs.__version__)
    print("Two task tables, 20 field controls and two linked result copies verified")
    for row in report["records"]:
        c = row["comparison"]
        print(hex(row["start"]), row["role"], c["bytes"], c["raw_equal_bytes"], "raw equal,",
              len(row["references"]), "operands, all byte mutations rejected")
