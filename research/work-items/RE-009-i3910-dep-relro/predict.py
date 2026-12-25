"""Infer disjoint RELRO placements with all subject data and RELA entries absent."""
from collections import defaultdict
from functools import cache
import struct

from byte_progress import require
from capture import digest
from verify import operands

# Compiler consumer, full-FDE start, offset of RIP displacement, data role.
REFS = (
    ("borrow", 0x14cb630, 7, "borrow"), ("boxed", 0x14cb970, 6, "boxed"),
    ("quote", 0x14cbe80, 8, "quote"), ("duration", 0x15eae30, 71, "duration"),
    ("base", 0x26e2a80, 349, "utf8"), ("base", 0x26e2a80, 299, "base_216"),
    ("base", 0x26e2a80, 356, "base_55"), ("base", 0x26e2a80, 275, "base_168"),
    ("decoder", 0x3046600, 61, "contract"),
    ("account", 0x3ebe630, 734, "slice"), ("slot", 0x3ebe950, 734, "slice"),
    ("contract", 0x3ec15a0, 734, "slice"),
    ("message", 0x4303220, 8, "message"),
    ("integer", 0x4ece490, 8, "integer"), ("format", 0x4ece5e0, 8, "format"),
    ("shlex", 0x5c67050, 1230, "shlex_410"), ("shlex", 0x5c67050, 1176, "shlex_224"),
    ("shlex", 0x5c67050, 1203, "shlex_225"),
)


def only(items, reason):
    values = set(items)
    require(len(values) == 1, f"{reason}: {len(values)} candidates")
    return values.pop()


def nearest(point, items):
    dist = min(abs(x-point) for x in items)
    return only((x for x in items if abs(x-point) == dist), "nearest")


def raw(row):
    return bytes.fromhex(row["raw"])


def agrees(row, body):
    data = bytearray(body)
    if len(data) != len(raw(row)):
        return False
    for off, *_ in row["fields"]:
        data[off:off+4] = bytes(4)
    return data == raw(row)


def addresses(n, lib):
    """Only code and unlinked compiler inputs are needed to identify the ranges."""
    output, groups = {}, defaultdict(list)
    for source, pc, off, key in REFS:
        row = lib["code"]["source_"+source]
        body = n.body(pc)
        require(agrees(row, body) and [off, 2, -4] in row["fields"], "compiler consumer "+source)
        f = operands(n.disassemble(pc, body), pc, pc+len(body))
        insn, a = f[off]
        require(insn.mnemonic == "lea" and insn.address+insn.size == pc+off+4, "RIP LEA")
        require(a == output.setdefault(key, a) and a % 8 == 0
                and n.section(a)["name"] == ".data.rel.ro", "consumer agreement")
        groups[key].append(dict(start=pc, sha256=digest(body), length=len(body), field=off,
                                instruction=bytes(insn.bytes).hex(), template=source))
    require(output.keys() == lib["records"].keys() and len(set(output.values())) == 16, "scope")
    spans = sorted((a, a+len(raw(lib["records"][key]))) for key, a in output.items())
    require(all(x[1] <= y[0] for x, y in zip(spans, spans[1:])), "overlap")
    return output, dict(groups)


def predict(n, lib):
    addrs, uses = addresses(n, lib)
    caller = {key: rows[0]["start"] for key, rows in uses.items()}
    code, records, types = lib["code"], lib["records"], lib["types"]
    result, support, witnesses = {}, {}, {}
    dyn = n.relative
    used = set(dyn.values())
    buckets = defaultdict(list)
    for pc, row in n.fdes.items():
        buckets[row["end"]-pc].append(pc)
    ro, = [s for s in n.sections if s["name"] == ".rodata"]
    base = ro["address"]
    blob = n.read(base, ro["size"])

    def string(text):
        data = text.encode()
        require(blob.count(data) == 1, "literal "+text)
        return base + blob.index(data)

    @cache
    def edges(pc):
        body = n.body(pc)
        witnesses[hex(pc)] = dict(length=len(body), sha256=digest(body))
        return {k: v for k, (_, v) in operands(n.disassemble(pc, body), pc, pc+len(body)).items()}

    @cache
    def hits(key):
        row = code[key]
        return sorted(a for a in buckets[len(raw(row))] if agrees(row, n.body(a)))

    def vacant(key):
        return sorted(set(hits(key))-used)

    def apply(key, slots, why, **evidence):
        row = records[key]
        body = raw(row)
        require(key not in result and set(slots) == {int(x) for x in row["fields"]}, "slot set")
        require(all(a not in dyn for a in range(addrs[key], addrs[key]+len(body))), "visible pointer")
        for off in slots:
            require(off % 8 == 0 and body[off:off+8] == bytes(8), "nonzero object pointer")
            if slots[off] in n.fdes:
                edges(slots[off])
        result[key] = dict(start=addrs[key], length=len(body), slots=slots, why=why, evidence=evidence,
                           consumers=uses[key], source_digest=digest(body))

    for key, row in records.items():
        if "path" in row:
            _, length, line, col = struct.unpack("<QQII", raw(row))
            require(length == len(row["path"].encode()), "path length")
            apply(key, {0: string(row["path"])}, "sole matching path", line=line, column=col)

    # Compiled custom-error pointer table with separate scalar length table.
    texts = {int(k): s for k, (s, _) in records["contract"]["fields"].items()}
    lens = edges(caller["contract"])[50]
    require(n.read(lens, 24) == struct.pack("<QQQ", *(len(texts[i]) for i in (0, 8, 16))),
            "decoder lengths")
    apply("contract", {k: string(t) for k, t in texts.items()}, "three unique messages", lengths=lens)

    durations = [a for a in hits("duration_method") if n.read(edges(a)[34], 8) == b"Duration"]
    require(len(durations) == 3, "Duration copies")
    apply("duration", {24: nearest(caller["duration"], durations)}, "nearest matching Duration formatter",
          methods=durations)

    utf = only(vacant("utf8_24"), "free FromUtf8Error formatter")
    require(n.read(edges(utf)[34], 23) == b"FromUtf8Errorbyteserror", "UTF-8 literals")
    choices = vacant("utf8_0")
    drop = nearest(caller["utf8"], choices)
    require(len(choices) == 4 and edges(drop)[16] == edges(caller["utf8"])[418], "allocator")
    other = only(set(hits("utf8_24"))-{utf}, "second FromUtf8Error")
    another = only((k-24 for k, v in dyn.items() if v == other), "second FromUtf8Error table")
    require(n.read(another, 32) == raw(records["utf8"]) and dyn[another] in hits("utf8_0")
            and dyn[another] != dyn[edges(other)[70]] and drop != dyn[edges(utf)[70]],
            "distinct Vec and FromUtf8Error drops")
    apply("utf8", {0: drop, 24: utf}, "vacant formatter and nearest free matching drop",
          other=another, available_drops=choices)

    # Four absent anyhow arrays. Three separate method roles must each
    # leave exactly four otherwise unused entries. No slot addends in these
    # four arrays or the two QuoteError trait tables are visible here.
    refs, boxes, casts = [vacant("message_"+k) for k in ("ref", "box", "cast")]
    require(len(refs) == len(boxes) == len(casts) == 4, "free accessor groups")
    support["vacancies"] = dict(ref=refs, box=boxes, cast=casts)
    zst = ("quote", "integer", "format")
    klass = (*zst, "message")
    cast = {key: only((x for x in casts if n.read(edges(x)[8], 16).hex() == types[key]["id"]),
                      key+" TypeId") for key in klass if key != "quote"}
    cast["quote"] = only(set(casts)-set(cast.values()), "remaining cast")

    # Establish disjoint peer groups using complete six-slot records.
    available = {}
    for k, method in dyn.items():
        if method not in hits("message_cast"):
            continue
        a = k-24
        if all(a+i in dyn for i in range(0, 48, 8)):
            ptrs = [dyn[a+i] for i in range(0, 48, 8)]
            if ptrs[1] in hits("message_ref") and ptrs[2] in hits("message_box") and ptrs[5] in hits("message_none"):
                available[a] = ptrs

    def siblings(key):
        peers = {}
        for step in (-48, 48):
            j = addrs[key]+step
            while j in available or j in {addrs[k] for k in klass}:
                if j in available:
                    peers[j] = available[j]
                j += step
        return peers

    cohorts = {key: siblings(key) for key in klass}
    require(cohorts["format"] == cohorts["integer"] and len(cohorts["integer"]) == 5 and
            len(cohorts["quote"]) == 14 and len(cohorts["message"]) == 3, "anyhow cohorts")
    support["cohorts"] = cohorts

    def trait(method):
        return only(edges(method).values(), "accessor target")

    def type_id(v):
        return edges(dyn[v+56])[6]

    mates = {}
    for key in ("integer", "format"):
        other = only((a for a, methods in cohorts["quote"].items()
                      if edges(methods[3])[8] == edges(cast[key])[8]), "corresponding ZST")
        methods = cohorts["quote"][other]
        mates[key] = [trait(methods[1]), trait(methods[2])]
        require(type_id(mates[key][0]) == edges(cast[key])[8], "concrete TypeId")
    support["zst_traits"] = mates

    # Match the missing two members of the neighboring 39-method TypeId
    # run. Only the borrowed type participates in downcast.
    present = {dyn[t+56] for group in mates.values() for t in group}
    pool = set(hits("borrow_56"))
    begin, end = min(present), max(present)
    while begin-16 in pool:
        begin -= 16
    while end+16 in pool:
        end += 16
    run = set(range(begin, end+16, 16))
    missing = run-used
    require(len(run) == 39 and run <= pool and len(missing) == 2, "local TypeId run")
    tid = only((x for x in missing if edges(x)[6] == edges(cast["quote"])[8]), "borrowed TypeId")
    boxed_tid = only(missing-{tid}, "boxed TypeId")
    support["type_run"] = dict(first=begin, last=end, free=sorted(missing),
                               emitted_quote_id=types["quote"]["id"],
                               outside_quote_id=n.read(edges(tid)[6], 16).hex())

    for i, key in enumerate(("borrow", "boxed")):
        out = {40: addrs[key]-32, 56: (tid, boxed_tid)[i]}
        nested = lib["supertraits"][key]
        require(n.read(out[40], 32) == raw(nested), "preceding Display table")
        peers = [v[i] for v in mates.values()]
        for other in peers:
            require(n.read(other, 24) == raw(records[key])[:24] and
                    dyn[other+40] == other-32 and dyn[other-8] == dyn[other+32], "ZST peer")
        for offset in nested["fields"]:
            out[32 if offset == 24 else 0] = dyn[out[40]+offset]
        for offset in ((48, 64, 80) if not i else (24, 48, 64, 72, 80)):
            out[offset] = only((dyn[p+offset] for p in peers), "peer slot")
        proof = {}
        if not i:
            out[24] = only(vacant("borrow_24"), "free Debug")
            require(n.read(edges(out[24])[14], 3) == b"Nul" and
                    n.read(edges(out[32])[14], 45) == b"cannot shell-quote string containing nul byte",
                    "quote literals")
            cause = []
            for candidate in vacant("borrow_72"):
                # The other two functions in this local group are both
                # referenced at Error::cause slots of complete peer vtables.
                adjacent = []
                for x in (candidate+16, candidate+32):
                    for slot, val in dyn.items():
                        if val == x and dyn.get(slot-32) == slot-104 and slot-16 in dyn:
                            adjacent.append(slot-72)
                if len(set(adjacent)) == 2:
                    cause.append((candidate, adjacent))
            (out[72], others), = cause
            proof = dict(cause_candidates=vacant("borrow_72"), adjacent_cause_tables=others)
        for off, dest in out.items():
            if off != 40:
                require(dest in hits(key+"_"+str(off)), "trait method "+key+str(off))
        apply(key, out, "paired Error tables and TypeId run", peers=peers, **proof)

    for key in klass:
        peers = cohorts[key]
        none = only((v[5] for v in peers.values()), "shared no_backtrace")
        proof = {}
        if key == "quote":
            ref, box = caller["borrow"], caller["boxed"]
            require(ref in refs and box in boxes, "quote accessors")
            other = [v for v in peers.values() if trait(v[1]) in {t[0] for t in mates.values()}]
            drop, front = [only((v[j] for v in other), "shared ZST callback") for j in (0, 4)]
        elif key == "message":
            ref = nearest(caller[key], refs)
            drop = only(vacant("message_drop"), "free message destructor")
            box = only((x for x in boxes if trait(x) not in (addrs["borrow"], addrs["boxed"])
                        and dyn[trait(x)] == edges(caller[key])[149]), "boxed message destructor")
            require(n.read(trait(ref)+8, 16) == struct.pack("<QQ", 24, 8) and
                    n.read(trait(box)+8, 16) == struct.pack("<QQ", 80, 8), "MessageError layout")
            front = only((v[4] for v in peers.values() if n.read(trait(v[2])+8, 8) == struct.pack("<Q", 80)),
                         "same allocation size")
            require(edges(drop)[18] == edges(front)[18], "message LazyLock")
        else:
            methods = []
            for free, anchor in zip((refs, boxes), mates[key]):
                methods.append(only((x for x in free if trait(x) not in (addrs["borrow"], addrs["boxed"])
                                     and type_id(trait(x)) == type_id(anchor)), key+" paired TypeId"))
            ref, box = methods
            methods = sorted(x for x in vacant(key+"_drop") if edges(x)[18] == edges(caller[key])[134])
            drop, front = methods
            require(max(v[0] for v in peers.values()) < front and
                    min(v[4] for v in peers.values()) > drop and
                    all(v[0] < v[4] for v in peers.values()), "callback ordering")
            proof = dict(type_sources=mates[key])
        if key in zst:
            require(edges(drop)[18] == edges(front)[18] == edges(caller[key])[134], "ZST cleanup")
        slots = [drop, ref, box, cast[key], front, none]
        for role, value in zip(("drop", "ref", "box", "cast", "front", "none"), slots):
            require(value in hits(key+"_"+role), key+" "+role)
        apply(key, {i*8: x for i, x in enumerate(slots)},
              "disjoint callback cohorts and unused accessors", **proof)
    for index, remaining in ((8, refs), (16, boxes), (24, casts)):
        require({result[key]["slots"][index] for key in klass} == set(remaining), "accessor bijection")
    require(result.keys() == records.keys(), "complete prediction")
    return dict(plan=result, support=support, witnesses=witnesses)
