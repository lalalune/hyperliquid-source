"""Bind the list cleanup and two independently placed LazyLock specializations."""
from bisect import bisect_right
from collections import defaultdict
import re
import struct

from sealed import LIST, VECTOR, FAST, EARLY, LATE, SIZE, NAMES, require, only, witness, sha, word


def links(o):
    return [dict(offset=i, width=4, kind=k, addend=v) for i, _, k, v in o["fields"]]


def same(items):
    return only(set(items))


def outside(t, model):
    pools = {}
    for name, obj in model.items():
        raw = bytes.fromhex(obj["body"])
        require(all(raw[i:i+4] == bytes(4) and v == -4 and k in (2, 4, 9)
                    for i, _, k, v in obj["fields"]), "object field")
        if name not in ("list", "short"):
            pools[name] = t.matches(name, raw, links(obj))
    return pools


def record(table, name, v):
    require(table.setdefault(name, v) == v, "disjoint conflict " + name)


def diagnostic(t, lazy):
    proof = lazy["diagnostic"]
    text = bytes.fromhex(proof["message"])
    file = bytes.fromhex(proof["path"])
    src = bytes.fromhex(proof["location"])
    require(len(text) == 60 and src == struct.pack("<QQII", 0, len(file)-1, 91, 18),
            "Once panic model")
    ro = only(s for s in t.sections if s["name"] == ".rodata")
    data = t.read(ro["address"], ro["size"])
    files = [ro["address"]+x.start() for x in re.finditer(re.escape(file), data)]
    messages = {ro["address"]+x.start() for x in re.finditer(re.escape(text), data)}
    locations = {p for p, path in t.relative.items() if path in files and t.read(p, 24) == src}
    require(len(files) == 1 and len(locations) == len(messages) == 36, "copy count")
    return messages, locations


def scan(t, frames, messages, locations):
    """Validate disjoint incoming calls and all matching 64-bit RIP LEAs."""
    sec = t.section(EARLY)
    code = t.data[sec["offset"]:sec["offset"]+sec["size"]]
    starts = sorted(t.fdes)
    pool = set(SIZE) | set(frames)
    direct, lea = defaultdict(list), {}
    decoded = {}
    for regex, size in ((rb"[\xe8\xe9]", 5), (rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", 7)):
        for m in re.finditer(regex, code):
            if m.end()+4 > len(code):
                continue
            pc = sec["address"]+m.start()
            dest = pc+size+word(code, m.end())
            if size == 5 and dest not in pool:
                continue
            if size == 7 and dest not in messages and dest not in locations:
                continue
            a = starts[bisect_right(starts, pc)-1]
            require(pc+size <= t.fdes[a]["end"], "outside FDE")
            if a not in decoded:
                raw = t.body(a)
                ins = list(t.decoder.disasm_lite(raw, a))
                require(sum(i[1] for i in ins) == len(raw), "complete caller")
                decoded[a] = {v: (n, name, arg) for v, n, name, arg in ins if n in (5, 7)}
            n, name, arg = decoded[a][pc]
            require(n == size, "instruction size")
            if n == 5:
                require(name in ("call", "jmp") and arg == hex(dest), "branch destination")
                direct[dest].append([a, pc, name])
            else:
                require(name == "lea" and "[rip" in arg, "RIP LEA")
                lea[pc] = (a, dest)
    return direct, lea


def lists(t, model, pools, shared):
    for key in ("entries", "chunks", "slice", "guard"):
        a = only(pools[key])
        for i, s, _, _ in model[key]["fields"]:
            if s in ("_rjem_sdallocx", "_Unwind_Resume") or "panic_in_cleanup" in s:
                record(shared, s, t.external(a)[i][1])
            if s == "sdallocx":
                record(shared, "_rjem_sdallocx", t.external(a)[i][1])
    def child(parent, item):
        i = only(j for j, s, _, _ in model[parent]["fields"] if s == model[item]["symbol"])
        return t.external(only(pools[parent]))[i][1]
    require(child("chunks", "short") == FAST and child("entries", "list") == LIST,
            "list consume links")
    node = child("entries", "vector")
    require(node in pools["vector"], "separate node drop")
    guard, slice_ = only(pools["guard"]), only(pools["slice"])
    require(t.external(guard)[101][1] == t.external(node)[20][1] == slice_, "one slice")
    symbol = model["vector"]["fields"][0][1]
    require(symbol == model["list"]["fields"][1][1] and "Entry" in symbol, "compiler slice identity")
    record(shared, symbol, slice_)
    guard_name = model["list"]["fields"][4][1]
    require("DropGuard" in guard_name and "Entry" in guard_name, "typed guard")
    record(shared, guard_name, guard)
    alternatives = {v: t.external(v)[20][1] for v in pools["vector"]}
    require(len(set(alternatives.values())) > 1, "vector copy control")
    pools["other_slices"] = sorted(set(alternatives.values()))
    snapshots = pools["snapshot0"]
    restores = pools["account"]
    require(snapshots == pools["snapshot2"] and restores == pools["slot"] == pools["contract"] and
            len(snapshots) == 2 and len(restores) == 3, "Storage peer sets")
    for a in snapshots:
        name = "snapshot0"
        entries = [t.external(a)[i][1] for i, s, _, _ in model[name]["fields"]
                   if "LinkedList" in s or "drop_in_place" in s]
        require(entries == [LIST, VECTOR, LIST, LIST, VECTOR], "snapshot cleanup")
    for a in restores:
        items = [t.external(a)[i][1] for i, s, _, _ in model["account"]["fields"] if "LinkedList" in s]
        require(items == [FAST, FAST], "restore cleanup")
    def ops(key):
        return [(x.mnemonic, x.op_str) for x in t.disassemble(0, bytes.fromhex(model[key]["body"]))]
    for key in ("guard", "list", "vector"):
        code = ops(key)
        require(code.count(("shl", "rax, 4")) == 2 and
                code.count(("lea", "rsi, [rax + rax*4]")) == 2, "80-byte scale")
    require(("add", "rbx, 0x50") in ops("slice") and ("imul", "rsi, rax, 0x810") in ops("short") and
            ("imul", "rsi, rbx, 0x810") in ops("account"), "size controls")
    t.proof["list_links"] = dict(consume_node=node, guard=guard, slice=slice_, candidates=alternatives,
                                 snapshot_callers=snapshots, restore_callers=restores)


def data(t, pools, messages, locations, lea):
    pairs = defaultdict(list)
    for pc, (a, d) in sorted(lea.items()):
        if d in messages:
            owner, loc = lea[pc+7]
            require(owner == a and loc in locations, "paired LEAs")
            pairs[d, loc].append(pc)
        else:
            require(lea[pc-7][1] in messages, "stray location")
    m, l = map(set, zip(*pairs))
    require(len(pairs) == len(m) == len(l) == 34, "visible bijection")
    open_m, open_l = messages-m, locations-l
    # Early copy is between two 24-byte Location records used by adjacent map operations.
    prev = max(a for a in t.fdes if a < EARLY)
    nxt = min(a for a in t.fdes if a > EARLY)
    require((t.fdes[prev]["end"]+15)&~15 == EARLY and (EARLY+SIZE[EARLY]+15)&~15 == nxt, "map neighbors")
    left, right = [{v for _, v in t.external(a).values()} for a in (prev, nxt)]
    early = only(v for v in open_l if v-24 in left and v+24 in right)
    paths = []
    for loc in (early-24, early+24):
        sz, line, col = struct.unpack("<QII", t.read(loc+8, 16))
        path = t.read(t.relative[loc], sz)
        require(path.endswith(b".rs") and line and col, "source neighbors")
        paths.append([loc, sz, line, col, sha(path)])
    # The last ConsensusCounter label ends immediately before the other message.
    counter = only(pools["counter"])
    require((t.fdes[counter]["end"]+15)&~15 == LATE, "counter adjacency")
    tail = t.disassemble(counter, t.body(counter))[-4:]
    require([(i.mnemonic, i.op_str) for i in tail[1:3]] == [("mov", "edx, 0xc"), ("mov", "rdi, rax")],
            "counter argument length")
    pos = t.external(counter)[tail[0].address+tail[0].disp_offset-counter][1]
    require(t.read(pos, 12) == b"RoundCatchUp" and pos+12 in open_m, "counter label")
    late = pos+12
    assigned = {EARLY: (only(open_m-{late}), early), LATE: (late, only(open_l-{early}))}
    # Optional check of assignments against all four visible lazy bodies.
    for a in pools["lazy"]:
        q = t.external(a)
        require((q[190][1], q[197][1]) in pairs, "visible owner pairing")
    t.proof["diagnostics"] = dict(observed=[[x, y, pcs] for (x, y), pcs in sorted(pairs.items())],
                                  counter=[counter, pos], neighbors=[prev, nxt], paths=paths,
                                  assignments=assigned)
    return assigned


def pairing(t, model, pools, direct, shared):
    frames = set(pools["frame"])
    lazy = set(pools["lazy"]) | {EARLY, LATE}
    require(len(frames) == len(lazy) == 6, "lazy and frame copies")
    def nearest(a, options):
        n = min(abs(a-x) for x in options)
        return only(x for x in options if abs(a-x) == n)
    decisions = {}
    for a in sorted(lazy):
        q = nearest(a, frames)
        require(nearest(q, lazy) == a, "mutual nearest")
        decisions[a] = q
        if a in SIZE:
            require(not direct[q], "candidate has a visible caller")
            continue
        require(len(direct[q]) == 4 and {p for p, pc, op in direct[q]} == {a}, "frame caller")
        edges = t.external(a)
        for i, s, _, _ in model["lazy"]["fields"]:
            if "BacktraceFrame" in s:
                require(edges[i][1] == q, "calibration error")
            elif s not in ("message", "location"):
                record(shared, s, edges[i][1])
    require(set(decisions.values()) == frames, "one frame per lazy")
    for q in frames:
        require({d for _, d in t.external(q).values()} == {shared["_rjem_sdallocx"]}, "frame free")
    t.proof["frame_pairs"] = decisions
    return decisions


def plan(t, model):
    pools = outside(t, model)
    msgs, locs = diagnostic(t, model["lazy"])
    direct, lea = scan(t, pools["frame"], msgs, locs)
    shared = {"_Unwind_Resume": witness.imports(t)["resume"]}
    lists(t, model, pools, shared)
    assigned = data(t, pools, msgs, locs, lea)
    frames = pairing(t, model, pools, direct, shared)
    for sym, d in shared.items():
        if sym == "_rjem_sdallocx" or "panicking" in sym:
            require(t.got(t.relative[d]) == d and t.relative[d] in t.fdes, "runtime GOT")
    frame_sym = model["lazy"]["fields"][0][1]
    targets = {a: dict(shared) for a in SIZE}
    for a, (msg, loc) in assigned.items():
        targets[a].update({"message":msg, "location":loc, frame_sym:frames[a]})
    pools.update(messages=sorted(msgs), locations=sorted(locs))
    t.proof["direct"] = dict(sorted(direct.items()))
    return targets, pools
