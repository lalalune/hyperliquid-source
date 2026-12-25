"""Disjoint call, data, task and unwind witnesses for two Storage dependency windows."""
import json
import struct

from capstone.x86 import X86_OP_IMM, X86_REG_FS

from image import WORK, TASK, JOIN, i32, require, one, sha


def packet(name):
    return WORK / ("RE-009-i3910-" + name)


def same(*values):
    return one(set(values))


def mask(fields):
    return {i for off, _, kind, _ in fields
            for i in range(off-(3 if kind == 22 else 0), off+4)}


def choose(image, obj):
    body = bytes.fromhex(obj["body"])
    return one(image.matches(body, mask(obj["fields"])))


def helper(v, folder, records, size):
    path = WORK / folder
    rows = json.loads((path/records).read_bytes())["records"]
    row = one(r for r in rows if r["end"]-r["start"] == size)
    off = row["source_offset"]
    text = (path/"bodies.bin").read_bytes()[off:off+size]
    require(sha(text) == row["source_body_sha256"], "helper compiler provenance")
    fields = [[r["offset"], "", r["kind"], r["addend"]] for r in row["relocations"]]
    return one(v.matches(text, mask(fields)))


def dispatch(v, addends):
    preceding, following = v.starts[v.starts.index(TASK)-1], v.starts[v.starts.index(TASK)+1]
    lo = v.edge(preceding, 0x280)
    hi = v.edge(following, 0x67)
    for owner, off, base in [(preceding, 0x280, lo), (following, 0x67, hi)]:
        require(v.insn(owner, off).mnemonic == "lea" and
                [v.insn(owner, off+i).mnemonic for i in (7, 11, 14)] == ["movsxd", "add", "jmp"],
                "dispatch consumer")
        entries = {base + v.word(base+i) for i in range(0, 16, 4)}
        require(len(entries) == 4 and all(owner <= dst < owner+v.length[owner] for dst in entries),
                "neighbor jump targets")
    base = lo + 16
    require(lo-v.edge(preceding, 0x67) == 16 and hi == base+4*len(addends),
            "dispatch alignment")
    targets = [TASK + add - i*4 for i, add in enumerate(addends)]
    return base, struct.pack("<4i", *(t-base for t in targets)), targets


def poll_drop(v, result):
    # In the output callback's Result destructor, failing the error-tag test enters
    # row disposal. Take through the +0x330 address calculation, stopping before
    # its local call. Search indexed functions without using the drop's address or size.
    require(v.insn(result, 0x10).op_str == "dword ptr [rdi], 2" and
            v.insn(result, 0x13).mnemonic == "jne", "Result discriminant")
    branch = v.insn(result, 0x13).operands[0].imm
    i = v.insn(result, 0x5f)
    require(i.mnemonic == "call" and v.insn(result, 0x58).op_str == "rdi, [rbx + 0x330]",
            "archive cleanup sequence")
    candidates = sorted(set(v.containing(v.read(branch, i.address-branch))))
    hits = []
    for a in candidates:
        v.insn(a, 0)
        # Pending (word 4) returns without freeing. Only the other edge
        # examines JoinError (dword 3) and ReaderError (dword 2).
        if any(off not in v.insns[a] for off in (0xd, 0x10, 0x14, 0x23, 0x27, 0x6f)):
            continue
        if [(v.insn(a, off).mnemonic, v.insn(a, off).op_str)
            for off in (0xd, 0x10, 0x23, 0x27, 0x6f)] == [
                ("mov", "rax, qword ptr [rdi]"), ("cmp", "rax, 4"),
                ("ret", ""), ("cmp", "eax, 3"), ("cmp", "eax, 2")]:
            hits.append(a)
    found = one(hits)
    require(v.insn(found, 0x14).mnemonic == "jne" and
            v.insn(found, 0x14).operands[0].imm == found+0x24, "pending return")
    for x, y in ((0x8d, 0xdd), (0xc4, 0x114), (0x1a8, 0x1f8), (0x1c7, 0x21a), (0x1d2, 0x225)):
        same(v.edge(result, x), v.edge(found, y))
    return found, candidates


def tls(v, a, off):
    i = v.insn(a, off)
    require(i.mnemonic == "mov" and i.operands[1].type == X86_OP_IMM, "local-exec context")
    return i.operands[1].imm


def count(v, a, off):
    i = v.insn(a, off)
    require(i.operands[0].mem.segment == X86_REG_FS and i.mnemonic in ("dec", "mov"),
            "panic-count TLS")
    return i.operands[0].mem.disp


def guard(v, stage):
    prior = packet("storage-residual-rebuilds")
    row = one(r for r in json.loads((prior/"census.json").read_bytes())["records"]
              if r["source_offset"] == 135)
    raw = (prior/"bodies.bin").read_bytes()[135:393]
    require(sha(raw) == row["source_body_sha256"], "guard compiler input")
    obj = dict(body=raw.hex(), fields=[[r["offset"], "", r["kind"], r["addend"]]
                                     for r in row["relocations"]])
    a = choose(v, obj)
    same(stage, v.edge(a, 0x72), v.edge(a, 0xce))
    return a


def task_table(v):
    obj = json.loads((packet("point-placement")/"objects.json").read_bytes())
    point, parent = [choose(v, obj[key]) for key in ("point", "poll")]
    edge = v.edge
    factory = edge(parent, 0x16e)
    table = edge(factory, 0xc1)
    same(edge(parent, 0x18f), JOIN)
    require(v.length[factory] == 747, "wrong factory")
    spawn = packet("point-spawn")
    require(v.read(table, 80) == (spawn/"table.bin").read_bytes() and
            struct.unpack("<3Q", v.read(table+56, 24)) == (1056, 32, 48), "point offsets")
    slots = json.loads((spawn/"records.json").read_bytes())["table"]["slots"]
    names = ["poll", "schedule", "dealloc", "try_read_output", "drop_join_handle_slow",
             "drop_abort_handle", "shutdown"]
    require([(s["offset"], s["role"], s["kind"], s["addend"]) for s in slots] ==
            [(8*i, name, 1, 0) for i, name in enumerate(names)], "compiler callback order")
    calls = {s["role"]: v.relative[table+s["offset"]] for s in slots}
    require(one(k for k, target in v.relative.items() if target == TASK) == table
            and calls["poll"] == TASK and len(set(calls.values())) == 7, "point assignment")
    require([v.length[a] for a in list(calls.values())[1:]] == [21, 68, 375, 674, 128, 200],
            "sibling callback extents")
    # Range dealloc and abort have the same two lengths. Require a shared
    # Cell with both the join-handle cleanup and shutdown, plus a shared Stage.
    same(edge(calls["dealloc"], 7), edge(calls["drop_join_handle_slow"], 0x16c),
         edge(calls["drop_abort_handle"], 0x2a), edge(calls["shutdown"], 0x72))
    same(edge(calls["drop_join_handle_slow"], 0xc8), edge(calls["drop_join_handle_slow"], 0x1a3),
         edge(calls["try_read_output"], 0x164))
    range_parent = 0x2a0acc0
    other = edge(edge(range_parent, 0x315), 0xca)
    scan = v.relative[other]
    require(v.length[scan] == 1734 and edge(scan, 0x257) == 0x2698000 and
            v.read(other+56, 8) == struct.pack("<Q", 120), "range poll control")
    # The other two source locations for this file belong to the two outer futures.
    origins = {edge(parent, 0x306), edge(range_parent, 0x4f1)}
    file = same(*(v.relative[a] for a in origins))
    require(v.read(file, 22) == b"db/src/block_reader.rs", "wrong reader")
    location = one(k for k, a in v.relative.items() if a == file and k not in origins
                   and v.read(k+8, 8) == struct.pack("<Q", 22))
    require(v.read(location+16, 8) == struct.pack("<II", 29, 26), "reader callsite")
    return dict(parent=parent, factory=factory, point=point, location=location,
                table=table, slots=calls, range_table=other, scan=scan)


def contract(v):
    info = task_table(v)
    edge = v.edge
    slots = info["slots"]
    output, shut = slots["try_read_output"], slots["shutdown"]
    cancel, complete = edge(shut, 0x5b), edge(shut, 0x6a)
    cell = same(edge(slots["dealloc"], 7), edge(shut, 0x72), edge(complete, 0x1c6))
    stage = same(edge(cell, 0x24), edge(cell, 0x77), edge(cancel, 0x76),
                 edge(complete, 0x15d), edge(output, 0x164))
    protection = guard(v, stage)
    result = same(edge(output, 0xc1), edge(stage, 0xb2))
    drop, candidates = poll_drop(v, result)
    scan = info["scan"]
    reader = same(edge(scan, 0x504), edge(scan, 0x5f9))
    clone = edge(info["parent"], 0x352)
    ignore = set(range(20, 24)) | set(range(44, 48))
    copies = list(v.matches(v.read(clone, v.length[clone]), ignore))
    require(reader in copies and reader != clone, "range cleanup copy")
    # Do not pretend that the copy's semantics alone identify its CGU.
    # Predict the reader used twice by this task's range-poll sibling.
    arc = same(edge(stage, 0x9d), edge(reader, 0x2a), edge(scan, 0x282))
    dealloc = same(edge(stage, 0x61), edge(reader, 0x12), edge(output, 0xb6))
    for a in copies:
        same(arc, edge(a, 0x2a))
        same(dealloc, edge(a, 0x12))
    info.update(row_cleanup_candidates=candidates, reader_copies=copies, guard=protection)
    # The independently compiled KV JoinHandle uses the same context and the
    # same two TLS destroy instantiations in the same call positions.
    same(cancel, helper(v, "RE-002-node115-part-vendored-crates-13-tokio-cancel-task",
                        "census.json", 547))
    kv = helper(v, "RE-009-i3912-block-read-join-poll", "records.json", 364)
    info.update(sibling_join=kv, cancel=cancel)
    context = same(tls(v, scan, 0x85), tls(v, protection, 0x1f), tls(v, cancel, 0x22),
                   tls(v, kv, 0x1c), tls(v, kv, 0xd8))
    local = same(count(v, scan, 0x528), count(v, cancel, 0x200),
                 count(v, scan, 0x531)-8, count(v, cancel, 0x209)-8)
    destroy = same(edge(protection, 0x47), edge(cancel, 0x4a), edge(scan, 0x13d), edge(kv, 0xef))
    register = same(edge(protection, 0x51), edge(cancel, 0x54), edge(kv, 0x4f), edge(kv, 0xf9))
    same(v.resume, edge(kv, 0x161), edge(cancel, 0x1bd), edge(protection, 0xf7))
    same(v.memcpy, edge(protection, 0x84), edge(output, 0xd6), edge(cancel, 0x8b))
    d = dict(context=context, cancel=cancel, cell=cell, sdalloc=dealloc,
             notified=edge(scan, 0x106), state120=edge(scan, 0x10d), panic=edge(scan, 0x119),
             ref_count=edge(scan, 0x3f0), state633=edge(scan, 0x3f7),
             unexpected=edge(scan, 0x11f), core373=edge(scan, 0x126), fmt=edge(scan, 0x132),
             destroy=destroy, register=register, block29=info["location"], point=info["point"],
             memcpy=v.memcpy, arc=arc, twice=edge(scan, 0x43b), task32=edge(scan, 0x442),
             expect=edge(scan, 0x44e), stage=stage, complete=complete, reader=reader,
             cleanup=same(edge(scan, 0x50e), edge(kv, 0x166), edge(cancel, 0x1c2)),
             task_id=same(edge(scan, 0x65c), edge(protection, 0xee), edge(cancel, 0x1b4)),
             result=result, catch=same(edge(scan, 0x517), edge(cancel, 0x1ef)),
             global_count=same(edge(scan, 0x51d), edge(cancel, 0x1f5)), local=local,
             resume=v.resume, guard=protection, kv_destroy=edge(kv, 0x45),
             coop=edge(kv, 0x115), defer=edge(kv, 0x11c), poll_drop=drop, restore=edge(kv, 0x14e))
    for role, text in (("notified", b"assertion failed: next.is_notified()"),
                       ("ref_count", b"assertion failed: self.ref_count() > 0"),
                       ("unexpected", b"internal error: entered unreachable code: unexpected stage"),
                       ("twice", b"[internal exception] blocking task ran twice.")):
        require(v.read(d[role], len(text)) == text, role)
    for role, suffix, line, col in [("state120", "task/state.rs", 120, 13),
                                      ("state633", "task/state.rs", 633, 9),
                                      ("core373", "task/core.rs", 373, 26),
                                      ("task32", "blocking/task.rs", 32, 14),
                                      ("coop", "task/coop/mod.rs", 397, 13)]:
        loc = d[role]
        n, x, y = struct.unpack("<QII", v.read(loc+8, 16))
        require((x, y) == (line, col) and v.read(v.relative[loc], n).endswith(suffix.encode()), role)
    return d, info
