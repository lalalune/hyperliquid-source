"""Infer external destinations before any held-out bytes or earlier comparison rows are available."""
from bisect import bisect_left
from objects import Unit, rels
from sealed import (HERE, READ, STARTS, WI, compiler, json, only, re, require, sha, struct, witness)

CONTRACT = WI / "RE-009-i3910-contract-decoder"
INDEX = WI / "RE-009-i3910-index-reference"
STORE = WI / "RE-011-node115-evm-table-store"
ACCOUNT = WI / "RE-009-i3910-account-link"
CODE_OFFSETS = [25, 129, 255, 372, 397, 567, 708, 717, 722, 743, 786, 797, 805, 816, 824, 830]


def item(folder, name):
    return json.loads((folder / name).read_bytes())


def body_match(t, label, obj, key):
    fields = [dict(offset=o, width=4, kind=k, addend=a, symbol=s) for o, k, a, s in obj[key]]
    return t.matches(label, bytes.fromhex(obj["raw"]), fields)


def readers(t):
    # The original table probe's deserialize calls produced *different* bodies.
    # Use compiler sections from the real typed account and contract experiments.
    account = item(ACCOUNT, "compiler.json")["body"]
    db = only(body_match(t, "DbAccountInfo", account, "fields"))
    uint_name = only(s for s in account["children"] if "5ruint7support5serde" in s and "11deserialize" in s)
    uint = account["children"][uint_name]
    forms = body_match(t, "Uint", uint, "refs")
    # The typed Uint::deserialize tests the human-readable byte at +0x24.
    # Follow the zero arm into the binary any_inner. The DbAccountInfo
    # reader also contains a separate human-readable path.
    incoming = bytes.fromhex(uint["raw"])
    ins = t.disassemble(0, incoming)
    cmp = only(i for i in ins if i.mnemonic == "cmp" and i.op_str == "byte ptr [rsi + 0x24], 0")
    jump = only(i for i in ins if i.address == cmp.address+cmp.size and i.mnemonic == "je")
    start = jump.operands[0].imm
    branch, name = only((o, s) for o, _, _, s in uint["refs"] if o > start)
    require(only(i for i in ins if i.address >= start and i.mnemonic == "call").address+1 == branch and
            all(s in {f[3] for f in account["fields"]} for _, _, _, s in uint["refs"]), "Uint modes")
    off = only(o for o, _, _, s in account["fields"] if s == name)
    decoders = body_match(t, "balance", account["children"][name], "refs")
    balance = t.external(db)[off][1]
    require(len(decoders) == 3 and balance in decoders and len(forms) == 6, "balance templates")
    uses = [a for a in forms if t.external(a)[branch][1] == balance]
    require(len(uses) == 1 and set(t.external(a)[branch][1] for a in forms) >= set(decoders),
            "binary Uint call")
    # The accompanying census also records observed edges. Check this projection
    # against its compiler geometry only after unsealing, in replay.verify().
    code = (CONTRACT / "bodies.bin").read_bytes()[:834]
    code_fields = [dict(offset=o, width=4, kind=4 if o in (25, 708, 722, 797, 816, 824) else 9,
                        addend=-4) for o in CODE_OFFSETS]
    require(all(code[o:o+4] == bytes(4) for o in CODE_OFFSETS), "contract probe fields")
    contract = only(t.matches("contract", code, code_fields))
    t.proof["binary"] = dict(account=db, account_field=off, uint_name=uint_name, shared_symbol=name,
                             uint=uses[0], uint_field=branch, selected=balance)
    return [balance, db, contract], decoders


def callers(t):
    # Read<> wrappers independently identify key, decoder, concat and cleanup.
    links, roots = [], []
    for idx, row in enumerate(compiler(READ)):
        a = only(t.matches("point-" + str(idx), row["body"], row["relocations"]))
        targets = [v for _, (_, v) in sorted(t.external(a).items())]
        require(len(targets) == 11 and targets[0] == STARTS[idx] and targets[5] == STARTS[(3, 5, 4)[idx]],
                "incoming point-read calls")
        roots.append(a)
        links.append(dict(start=a, key=targets[0], concat=targets[1], free=targets[2],
                          pin=targets[3], reader=targets[5], pair=targets[9], resume=targets[10]))
    require(len({r["pin"] for r in links}) == 1, "shared get_pinned")
    t.proof["reads"] = links
    shared = {k: only({x[k] for x in links}) for k in ("concat", "pair", "free", "resume")}
    # Independent LT hash stores own two-step key construction and I/O release.
    data = (STORE / "body.bin").read_bytes()
    store_rows = []
    for i, row in enumerate(item(STORE, "records.json")["records"]):
        at = row["source_offset"]
        code = data[at:at+row["end"]-row["start"]]
        require(sha(code) == row["source_body_sha256"], "store compiler hash")
        a = only(t.matches("write-" + str(i), code, row["relocations"]))
        edges = t.external(a)
        groups = {}
        for role, part in (("malloc", "_rjem_malloc"), ("free", "_rjem_sdallocx"), ("concat", "6concat"),
                           ("io", "io..error..Error"), ("pair", "ptr67drop_in_place"), ("memcpy", "memcpy")):
            offsets = [r["offset"] for r in row["relocations"] if part in r["symbol"]]
            address = only({edges[o][1] for o in offsets})
            require(shared.setdefault(role, address) == address, "writer consensus " + role)
            groups[role] = dict(address=address, offsets=offsets)
        store_rows.append(dict(start=a, groups=groups))
    t.proof["stores"] = store_rows
    require(len(store_rows) == 2 and shared["malloc"] in t.relative and shared["free"] in t.relative,
            "allocator slots")
    return shared, roots


def bases(t):
    link = only(r for r in item(INDEX, "links.json")["native"]["matches"] if r["size"] == 398)
    raw = (INDEX / "object.bin").read_bytes()[link["offset"]:link["offset"]+398]
    fields = [dict(offset=f["offset"], kind=f["kind"], width=4, addend=f["object_addend"],
                   symbol=f["object_symbol"]) for f in link["fields"]]
    a = only(t.matches("archive", raw, fields))
    links = t.external(a)
    roles = {"engine": 0x80, "error_fmt": 0x8f, "string_fmt": 0xa0, "format": 0xac,
             "format_inner": 0xbc, "switch": 0xf6, "io": 0x109, "error": 0x17c, "panic": 0x18a}
    dest = {role: links[off][1] for role, off in roles.items()}
    dest["alphabet"] = t.external(dest["engine"])[0x8c][1]
    require(dest["switch"] < dest["alphabet"], "separate archive order")
    t.proof["archive_fields"] = dict(start=a, offsets=roles, addresses=dest)
    return dest


def ends(t, anchor):
    # Only inspect the other FDEs. No covered record may supply a stop.
    cie = t.fdes[anchor]["cie"]
    stream = sorted((f["fde"], a) for a, f in t.fdes.items() if f["cie"] == cie and a not in STARTS)
    require(len(stream) == 47999 and all(x[1] < y[1] for x, y in zip(stream, stream[1:])),
            "Rust personality FDE order")
    markers = []
    for pos, a in stream:
        end = pos + 4 + struct.unpack_from("<I", t.data, pos)[0]
        tail = t.data[pos+16:end]
        pad = len(tail) - witness.unwind.program_end(tail)
        require(0 <= pad <= 7 and (not pad or tail[-pad:] == bytes(pad)), "CFA padding")
        if pad >= 4:
            markers.append(a)
    require(len(markers) == 232, "padding boundaries")
    return markers


def private(t, unit, shared, pools, point):
    marks = ends(t, point)
    # If a local helper precedes its owner, no terminal frame of the
    # owner's CIE can separate the two. For a helper following it, allow
    # one such frame because the helper may belong to a different CIE.
    by_root = {}
    for a in STARTS[3:]:
        j = bisect_left(marks, a)
        lower, nearby, upper = marks[j-1:j+2]
        evidence = dict(lower=lower, allowed=nearby, upper=upper)
        for role in ("string_fmt", "error"):
            candidates = pools[role]
            v = only(x for x in candidates if lower < x <= upper)
            require(len([x for x in candidates if lower < x]) > 1
                    and len([x for x in candidates if x <= upper]) > 1, "both bounds necessary")
            require(shared.setdefault(role, v) == v, "local copy disagreement")
            evidence[role] = v
        by_root[hex(a)] = evidence
    drops = {a: t.external(a)[unit.nested][1] for a in pools["error"]}
    require(only(a for a, dest in drops.items() if dest == shared["io"]) == shared["error"],
            "disjoint nested I/O cleanup")
    require(len(t.body(shared["io"])) == 209 and len(unit.obj.section(unit.local["io"])) == 173,
            "different I/O cleanup lengths")
    t.proof["local"] = dict(markers=len(marks), digest=sha(b"".join(struct.pack("<I", a) for a in marks)),
                            roots=by_root, nested_io={hex(k): v for k, v in drops.items()})
    return marks


def data(t, unit, shared, other, pools):
    ro = only(s for s in t.sections if s["name"] == ".rodata")
    base = ro["address"]
    raw = t.read(base, ro["size"])

    def matches(value):
        return [base+m.start() for m in re.finditer(re.escape(value), raw)]

    tables = []
    for a in STARTS[3:]:
        entries = unit.switches[a][1]
        # Unmerged switch sections are aligned to four bytes. Locate their
        # complete seven signed offsets, using the compiler's section addends.
        candidates = []
        for j, (x,) in enumerate(struct.iter_unpack("<i", raw[:len(raw)//4*4])):
            addr = base+4*j
            if addr+x == a + entries[0] and raw[4*j:4*j+28] == struct.pack("<7i", *(a+y-addr for y in entries)):
                candidates.append(addr)
        tables.append(only(candidates))
    require(tables == [tables[0]+28*i for i in range(3)], "complete independent switches")
    pools["switch"] = tables
    pools["format"] = matches(bytes.fromhex(unit.shape("format")["hex"]))
    shared["format"] = only(v for v in pools["format"] if t.read(v-1, 1) == bytes(1))
    require(len(pools["format"]) == 38 and shared["format"] == other["format"], "archive format")
    pools["alphabet"] = matches(bytes.fromhex(unit.shape("alphabet")["hex"]))
    require(len(pools["alphabet"]) == 2, "two engine constants")
    shared["alphabet"] = only(v for v in pools["alphabet"] if v >= tables[-1]+28)
    require(only(v for v in pools["alphabet"] if v != shared["alphabet"]) == other["alphabet"],
            "other engine belongs to archive specialization")
    return tables


def infer(t, unit):
    require(t.sealed, "sealed phase")
    shared, roots = callers(t)
    reads, balances = readers(t)
    other = bases(t)
    pools = {"read": balances}
    for role in ("pair", "string_fmt", "error", "io"):
        sec = unit.local.get(role)
        if role == "pair":
            field = only(f for f in unit.rows[STARTS[0]][2] if f["role"] == role)
            sec = unit.obj.syms[field["index"]][2]
        pools[role] = t.matches("local_" + role, unit.obj.section(sec), rels(unit.obj, sec))
    require([len(pools[k]) for k in ("pair", "string_fmt", "error", "io")] == [119, 63, 8, 1],
            "private code populations")
    require(shared["pair"] in pools["pair"] and shared["io"] not in pools["io"], "typed store calls")
    for role in ("panic", "handle", "base64", "error_fmt", "format_inner", "concat"):
        choices = t.raw_hits(unit.shape(role))
        pools[role] = choices
        if role == "concat":
            require(len(choices) == 2 and shared["concat"] in choices, "concat copies")
        elif role == "base64":
            shared[role] = only(choices)
        else:
            shared[role] = t.got(only(choices))
    witness.imports(t)
    require(all(t.proof["imports"][r] == shared[r] for r in ("memcpy", "resume")), "imports")
    require(all(other[r] == shared[r] for r in ("error_fmt", "format_inner", "panic")), "format helpers")
    markers = private(t, unit, shared, pools, roots[0])
    require(bisect_left(markers, other["engine"]) + 1 < bisect_left(markers, STARTS[0]),
            "distinct archive input")
    tables = data(t, unit, shared, other, pools)
    plan = {}
    for j, a in enumerate(STARTS):
        values = shared if j < 3 else dict(shared, read=reads[j-3], switch=tables[j-3])
        plan[a] = {row["role"]: values[row["role"]] for row in unit.rows[a][2]}
    t.proof["pools"] = pools
    t.proof["shared"] = shared
    return plan
