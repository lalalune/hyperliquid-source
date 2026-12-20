"""Validate Linux #115 queue drain code and its two independent call paths."""
from functools import lru_cache
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as unwind
from byte_progress import compare, digest, require

QUEUE = HERE.parent / "RE-008-node115-server-queues"
RECEIVERS = HERE.parent / "RE-002-node115-tokio-mpsc-receivers-link"
spec = importlib.util.spec_from_file_location("queue_witnesses", QUEUE / "compare.py")
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
TYPES = {0x2C90380: "PeerView", 0x2C8E400: "Task", 0x2C8E830: "Message"}
HIGH = 1 << 63
STOP = 1 << 64
FREE, PANIC, RESUME = 0x64DF4A0, 0x64DF4C0, 0x63F0A50
COPY, FAILED, LOCATION = 0x64DF508, 0x64DF830, 0x644EE80


@lru_cache(maxsize=1)
def image():
    node = unwind.load_target()
    require(digest(node.data) == q.SHA, "wrong target")
    q.data = node.data
    q.elf = ELFFile(io.BytesIO(q.data))
    q.index = node.fdes
    q.relative = {a: dest for a, typ, dest in
                  struct.iter_unpack("<QQq", q.elf.get_section_by_name(".rela.dyn").data()) if typ == 8}
    for a, v in ((FREE, 0x635DE30), (PANIC, 0x1680CAB), (FAILED, 0x1680C10)):
        require(q.relative[a] == v and v in node.fdes, "target slot")
    imported(node, RESUME, "_Unwind_Resume")
    imported(node, COPY, "memcpy")
    return node


def read_data(exe, name, addr, size):
    section = exe.secs[name]
    require(section["address"] <= addr and addr+size <= section["address"]+section["size"], "data range")
    p = exe._offset(name, addr)
    return exe.data[p:p+size]


def imported(exe, addr, name):
    section, kind = ".rela.dyn", 6
    if name == "_Unwind_Resume":
        call = read_data(exe, ".plt", addr, 6)
        require(call[:2] == b"\xff\x25", "resume stub")
        addr = q.destination(call, addr, 2)
        section, kind = ".rela.plt", 7
    names = [n for n, _, _ in exe._symtab(".dynsym", ".dynstr")]
    sec = exe.secs[section]
    blob = exe.data[sec["offset"]:sec["offset"]+sec["size"]]
    require([names[info >> 32] for at, info, add in struct.iter_unpack("<QQq", blob)
             if at == addr and (info & 0xFFFFFFFF) == kind and add == 0] == [name], "import")


def witness(a):
    """Predict both direct calls from an independent receiver, before reading this drain."""
    node = image()
    parent, size, *_ = q.DRAINS[a]
    code = node.body(parent, node.frame(parent)["range"])
    require(code[249] == code[279] == 0xE8, "receiver calls")
    pop, release = [q.destination(code, parent, p) for p in (250, 280)]
    require(pop in node.fdes and release in node.fdes, "receiver targets")
    i, = [i for i, item in enumerate(q.QUEUES) if item[4] == a]
    name, width, _, _, _, left, right = q.QUEUES[i]
    ctor = 0x2CEE240 + i*0x210
    data = node.body(ctor, node.frame(ctor)["range"])
    require(len(data) == 514 and data[0x1EF] == 0xE8 and q.destination(data, ctor, 0x1F0) == a,
            "constructor cleanup")
    require(struct.unpack_from("<I", data, 32)[0] == 32*width+32, "allocation")
    return dict(receiver=parent, pop=pop, release=release, constructor=ctor,
                label=name, width=width, callers=[left, right], length=size)


def expected(a):
    _, size, _, _, _, drop = q.DRAINS[a]
    path = witness(a)
    return [(58, 4, "3pop17h", path["pop"]), (drop, 4, "4drop17h", path["release"]),
            (drop+16, 9, "_rjem_sdallocx", FREE), (size-10, 4, "_Unwind_Resume", RESUME),
            (size-4, 9, "panic_in_cleanup", PANIC)]


@lru_cache(maxsize=3)
def pop_targets(a):
    """Use the already registered receiver evidence for the auxiliary list walk."""
    proof = json.loads((RECEIVERS / "linked-comparison.json").read_bytes())
    require(proof["target_sha256"] == q.SHA and proof["pools"]["list"][2] == LOCATION, "pop source")
    rec, = [r for r in proof["records"] if r["start"] == a]
    require(rec["end"] == image().fdes[a]["end"], "pop range")
    names = {FREE: "_rjem_sdallocx", COPY: "memcpy", LOCATION: "list.rs",
             FAILED: "unwrap_failed"}
    roles = [(off, kind, names[d], d) for off, kind, _, d, add in rec["builds"][0]["fields"] if add == -4]
    require([d for off, k, name, d in roles] ==
            [FREE]+([COPY] if a != 0x2CCEB30 else [])+[LOCATION, FAILED], "pop roles")
    return roles


def field(at, kind, role, dest):
    return dict(offset=at, width=4, kind=kind, addend=-4, role=role, destination=dest)


def place(a, raw, fields, local=None):
    """Place only complete fields that are independently known for this body."""
    require(len(raw) == image().frame(a)["range"], "extent")
    data = bytearray(raw)
    expected_sites = expected(a) if a in TYPES else pop_targets(a)
    for actual, entry in zip(fields, expected_sites, strict=True):
        off, kind, _, dest = entry
        require(actual == field(*entry) and raw[off:off+4] == bytes(4), "operand")
        pc, value = (a, dest) if local is None else (local[0], local[1][off])
        struct.pack_into("<i", data, off, value-(pc+off+4))
    return bytes(data)


def interval(a, data):
    """Express the signed and unsigned predicates as half-open ranges of u64 bits."""
    _, size, _, imm, jump, drop = q.DRAINS[a]
    require(len(data) == size and data[imm-2:imm] == b"\x49\xbd", "threshold operand")
    threshold, = struct.unpack_from("<Q", data, imm)
    compare_op, branch = list(q.cs.disasm(data[62:jump+2], 62))
    operand = "qword ptr [rsp + 8], r13" if a == 0x2C8E830 else "qword ptr [rsp], r13"
    require(compare_op.mnemonic == "cmp" and compare_op.op_str == operand and
            branch.address == jump and branch.operands[0].imm == drop+6, "exit path")
    signed = a == 0x2C90380
    require(HIGH <= threshold < HIGH+16 and
            branch.mnemonic in (("jl", "jle") if signed else ("ja", "jae")), "exit test")
    if signed:
        return HIGH, threshold+(branch.mnemonic == "jle")
    return threshold+(branch.mnemonic == "ja"), STOP


def list_location(obj, idx, app, addr):
    _, _, sec, pos, _ = obj.syms[idx]
    buf = obj.section(sec)
    kind, i, add = obj.relocations(sec)[pos]
    require(kind == 1 and buf[pos:pos+8] == bytes(8), "file relocation")
    _, _, lab, base, _ = obj.syms[i]
    pointer = app.slots[addr]
    va = app.symbols[pointer] if pointer in app.symbols else int(pointer, 16)
    for blob, fetch in (
        (buf[pos:pos+24], lambda n: obj.section(lab)[base+add:base+add+n]),
        (read_data(app, ".data.rel.ro", addr, 24), lambda n: read_data(app, ".rodata", va, n)),
        (q.read(LOCATION, 24), lambda n: q.read(q.relative[LOCATION], n)),
    ):
        _, length, line, col = struct.unpack("<QQII", blob)
        path = fetch(length)
        require(len(path) == length and path.endswith(b"mpsc/list.rs") and
                (line, col) == (416, 45), "pop location")


def compare_one(obj, app, functions, name, a):
    sec, start, length = functions[name]
    require(not start and obj.section_name(sec) == ".text."+name, "section")
    raw = obj.section(sec)
    pc = app.symbols[name]
    target = image()
    native = target.body(a, target.frame(a)["range"])
    require(len(raw) == length == len(native), "function length")
    live = app.body(pc, length)
    goals = expected(a) if a in TYPES else pop_targets(a)
    fields, local, callees = [], {}, {}
    for (off, (kind, idx, add)), requirement in zip(sorted(obj.relocations(sec).items()), goals, strict=True):
        p, typ, role, dest = requirement
        symbol = obj.symbol(idx).removeprefix(".text.")
        require((off, kind, add) == (p, typ, -4), "relocation type")
        actual = q.destination(live, pc, off)
        if dest == LOCATION:
            list_location(obj, idx, app, actual)
        else:
            require(role in symbol, "symbol")
            if dest in (RESUME, COPY):
                require(role == symbol, "import symbol")
                imported(app, actual, role)
            elif kind == 9:
                require(app.slots[actual] == symbol, "GOT target")
            else:
                require(symbol in functions and app.symbols[symbol] == actual, "direct callee")
                require("11Rx$LT$T$GT$3pop17h" in symbol if off == 58 else
                        "Release$LT$T$GT$" in symbol, "callee family")
                callees[dest] = symbol, app.frame(actual)["range"]
        fields.append(field(*requirement))
        local[off] = actual
    require(place(a, raw, fields, (pc, local)) == live, "local placement")
    require(place(a, raw, fields) == native, "reference placement")
    counts = compare(raw, native, fields)
    require(counts["relocation_qualified"], "fixed bytes")
    frame = target.frame(a)
    for test in (obj.frame(sec, 0), app.frame(pc)):
        require(not unwind.differences(test, frame), "frame, personality or exceptions")
    print(hex(a), length, "raw", counts["raw_equal_bytes"], "fixed", counts["equal_non_relocation_bytes"],
          "fields", len(fields), "sites", len(frame["sites"] or []))
    return raw, dict(start=a, end=a+length, source_body_sha256=digest(raw),
                     target_body_sha256=digest(native), relocations=fields, comparison=counts,
                     sites=frame["sites"] or [], personality=frame["personality"],
                     cie=frame["cie"].hex(), cfa=frame["cfa"].hex(), table=(frame["lsda"] or b"").hex()), callees


def inspect(folder):
    target = image()
    path, = folder.glob("channel.channel.*.o")
    obj = unwind.Object(path.read_bytes())
    functions = {label: (sec, start, length) for names, sec, start, length in obj.functions() for label in names}
    app = unwind.Image((folder/"channel").read_bytes())
    records, body = [], bytearray()
    for a, payload in TYPES.items():
        label, = [n for n in functions if "ArcInner$LT$tokio..sync..mpsc..chan..Chan" in n
                  and "Release$LT$messages.."+payload+"$GT$" in n]
        raw, row, calls = compare_one(obj, app, functions, label, a)
        w = witness(a)
        pop, size = calls[w["pop"]]
        _, support, _ = compare_one(obj, app, functions, pop, w["pop"])
        w.update(local_release_bytes=calls[w["release"]][1],
                 target_release_bytes=target.frame(w["release"])["range"])
        require(size == support["end"]-support["start"], "pop length")
        print(w["label"], "payload", w["width"], "release sizes",
              w["local_release_bytes"], w["target_release_bytes"])
        bounds = interval(a, raw)
        require(bounds == interval(a, target.body(a, len(raw))), "predicate")
        records.append(dict(**row, source_offset=len(body), witness=w,
                            predicate=bounds, pop=support))
        body.extend(raw)
    return bytes(body), dict(sha256=q.SHA, records=records)


def contrast(a, raw, fields):
    """Require the paired threshold change. Reject changing either byte on its own."""
    node = image()
    _, size, _, imm, jump, _ = q.DRAINS[a]
    target = node.body(a, size)
    placed = place(a, raw, fields)
    diff = [i for i, (x, y) in enumerate(zip(placed, target, strict=True)) if x != y]
    require(diff == [imm, jump], "control offsets")
    wanted = interval(a, target)
    require(interval(a, placed) == wanted, "different exit set")
    for off in diff:
        trial = bytearray(placed)
        trial[off] = target[off]
        require(interval(a, trial) != wanted, "unpaired change accepted")
    return diff


def controls(folder):
    """Keep the same input source and change only the final crate's codegen units."""
    image()
    found = {}
    for path in sorted(folder.glob("channel.channel.*.o")):
        obj = unwind.Object(path.read_bytes())
        for names, sec, offset, length in obj.functions():
            for a, payload in TYPES.items():
                label = [n for n in names if "ArcInner$LT$tokio..sync..mpsc..chan..Chan" in n
                         and "Release$LT$messages.."+payload+"$GT$" in n]
                if not label:
                    continue
                require(len(label) == 1 and not offset and a not in found and
                        obj.section_name(sec) == ".text."+label[0], "split source")
                raw = obj.section(sec)
                require(len(raw) == length and
                        not unwind.differences(obj.frame(sec, 0), image().frame(a)), "split frame")
                fields = []
                for (pos, (kind, idx, add)), goal in zip(sorted(obj.relocations(sec).items()),
                                                        expected(a), strict=True):
                    off, typ, role, dest = goal
                    require((pos, kind, add) == (off, typ, -4) and role in obj.symbol(idx), "split operand")
                    fields.append(field(*goal))
                found[a] = raw, fields
    buf = bytearray()
    records = []
    for a in TYPES:
        raw, fields = found[a]
        diff = contrast(a, raw, fields)
        print("split", hex(a), len(raw), "differences", *diff, "same exit interval")
        records.append(dict(start=a, offset=len(buf), length=len(raw), differences=diff,
                            source_sha256=digest(raw), relocations=fields))
        buf.extend(raw)
    return bytes(buf), records
