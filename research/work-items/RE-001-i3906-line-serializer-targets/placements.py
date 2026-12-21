"""Separate equal compiler sections using the other writers and the drain caller."""
from bisect import bisect_right
from functools import lru_cache
import json
import re
import struct

from roles import HERE, ROOTS, CATCH, LIVE, REPLICA, EARLY, LATE, RECORD, p, r, require

OLD = HERE.parent / "RE-001-node115-alt-line-writer-placements"
NEG = HERE.parent / "RE-002-i3929-harness-same-extent-wave2"
DRAIN = 0x5A8B130
CALLERS = {
    CATCH: (0x2D23610, 0x2D24B1A, "lea rdx, [rsp + 0xc0]"),
    LIVE: (0x4E3A020, 0x4E3A15C, "mov rdx, r12"),
    REPLICA: (0x595A6B0, 0x595AB43, "mov rdx, qword ptr [rsp + 0xb0]"),
}


@lru_cache(maxsize=None)
def extents(size):
    return sorted(a for a, row in r.idx.items() if row["end"] == a+size)


def census(raw, offsets):
    mask = {i for off in offsets for i in range(off, off+4)}
    require(len(mask) == 4*len(offsets) and min(mask) >= 0 and max(mask) < len(raw), "operand limits")
    require(all(raw[k] == 0 for k in mask), "compiler placeholders")
    candidates = extents(len(raw))
    keep = [k for k in range(len(raw)) if k not in mask]
    matches = []
    for a in candidates:
        body = r.body(a)
        if all(raw[i] == body[i] for i in keep):
            matches.append(a)
    return dict(length=len(raw), fixed=len(keep), functions=len(candidates), matches=matches)


def call(a, off):
    body = r.body(a)
    require(body[off-1] == 0xE8 and any(
        m.address == off-1 and m.mnemonic == "call" and m.size == 5 for m in r.decode(body)
    ), "direct call")
    return r.destination(body, a, off)


def read_keys(a, positions):
    b = r.body(a)
    result = []
    for off, name in positions:
        dest = r.destination(b, a, off)
        require(b[off-3:off] == b"\x48\x8d\x35" and r.read(dest, len(name)) == name, "field name")
        result.append(dest)
    return result


def sibling_keys(a):
    first, _, _ = read_keys(a, [(62, b"height"), (104, b"abci_digest"), (138, b"exchange_abci_hash")])
    return first, call(a, 77), call(a, 119)


def quorum_keys(a):
    first, _ = read_keys(a, [(62, b"height"), (96, b"d")])
    return first, call(a, 77), call(a, 114)


def previous():
    old = json.loads((OLD / "records.json").read_bytes())
    return {row["start"]: row for row in old["records"] if row["function"] == "put"
            and row["end"]-row["start"] == 388}


def drop(row):
    item, = [f for f in row["placements"] if f["offset"] == 174]
    require(item["rule"] == "nearest", "published drop rule")
    return item["destination"]


def typed_sections(pending, funcs):
    """Follow put's sole record-specific call in the object before target placement."""
    sections = {}
    for a, _, _, obj, sec in pending:
        fields = obj.relocations(sec)
        kind, i, add = fields[79]
        name = p.symbol(obj.symbol(i))
        tag = "Replica" if a == REPLICA else "Quorum"
        require((kind, add) == (4, -4) and "diag.."+tag in name and "9serialize" in name, "typed edge")
        (owner, part), = funcs[name]
        sections[a] = (obj.section(sec), sorted(fields), owner.section(part), sorted(owner.relocations(part)))
    require(set(sections) == set(ROOTS), "writer set")
    return sections


def unique(items):
    require(len(items) == 1, "ambiguous placement")
    return items[0]


def choose(sections):
    old = previous()
    results, peers = {}, {}
    for a, (raw, offsets, record, fields) in sections.items():
        require(r.sha(raw) == old[a]["prior_body_sha256"], "previous writer")
        same = census(record, fields)
        if a == REPLICA:
            chosen = unique(same["matches"])
            require(chosen == call(DRAIN, 363), "separate replica drain")
            read_keys(chosen, [(58, b"abci_block"), (103, b"resps"), (141, b"height")])
            basis = dict(caller=DRAIN, call=DRAIN+362)
        else:
            # Exclude all three measured writers. Use sibling rows with the
            # previously published drop and a 323-byte hash record.
            near = [(b, call(b, 79)) for b in sorted(old) if b not in sections
                    and old[b]["prior_body_sha256"] == r.sha(raw) and drop(old[b]) == drop(old[a])]
            sibling, target = unique([(b, t) for b, t in near if t in extents(323)])
            signature = sibling_keys(target)
            chosen = unique([t for t in same["matches"] if quorum_keys(t) == signature])
            peers[a] = sibling
            basis = dict(sibling=sibling, record=target, drop=drop(old[a]),
                         height=signature[0], integer=signature[1], digest=signature[2])
        results[a] = dict(census=same, destination=chosen, basis=basis)
    require(len(set(peers.values())) == 2, "distinct siblings")
    require({a:v["destination"] for a, v in results.items()} == ROOTS, "placements")
    return results


def partial(raw, a, fields):
    row = previous()[a]
    placed = bytearray(raw)
    by_offset = {f["offset"]: f["destination"] for f in row["placements"]}
    require(len(by_offset) == 10 and len(fields) == 11, "ten previous operands")
    for f in fields:
        off = f["offset"]
        if off == 79:
            continue
        require(f["destination"] == by_offset.pop(off), "prior destination")
        struct.pack_into("<i", placed, off, f["destination"]-a-off-4)
    start = row["source_offset"]
    expected = (OLD / "linked-code.bin").read_bytes()[start:start+388]
    require(not by_offset and placed == expected and r.sha(placed) == row["source_body_sha256"],
            "ten original placements")
    require(placed[79:83] == bytes(4) and row["relocations"][0]["offset"] == 79, "open call")
    return expected


def former():
    records = json.loads((NEG / "census.json").read_bytes())["records"]
    row, = [v for v in records if v["start"] == EARLY]
    pos = row["source_offset"]
    raw = (NEG / "bodies.bin").read_bytes()[pos:pos+281]
    require(r.sha(raw) == row["source_body_sha256"] and row["crate"] == "alloy_eip2930", "earlier build")
    stats = p.compare(raw, r.body(EARLY), row["relocations"])
    require(stats["non_relocation_difference_offsets"] == [58, 72, 106], "previous disagreement")
    return dict(id=row["id"], source_body_sha256=r.sha(raw), comparison=stats)


def instructions(a):
    seq = r.decode(r.body(a))
    require(sum(m.size for m in seq) == len(r.body(a)), "complete decoded FDE")
    return seq


def at(a, expected):
    seq = instructions(a)
    for i, text in expected.items():
        require(seq[i].mnemonic+" "+seq[i].op_str == text, f"instruction {a:#x} #{i}")


def check_abi():
    for a, (base, pc, arg) in CALLERS.items():
        before, = [f for f in instructions(base) if base+f.address+f.size == pc]
        require(before.mnemonic+" "+before.op_str == arg, "line input")
        at(a, {5: "mov rbx, rdx", 17: "lea rsi, [rsp + 0x18]", 18: "mov rdi, rbx"})
    for a in (EARLY, LATE):
        at(a, {4: "mov rbx, rdi", 15: "lea rcx, [rbx + 0x20]", 18: "mov edx, 6",
               26: "mov edx, 1", 27: "mov rcx, rbx"})
    at(RECORD, {4: "mov rbx, rdi", 17: "mov edx, 0xa", 18: "mov rcx, rbx",
                24: "lea rcx, [rbx + 0x58]", 27: "mov edx, 5", 33: "sub rbx, -0x80",
                36: "mov edx, 6", 37: "mov rcx, rbx"})
    at(DRAIN, {59: "lea rdi, [rsp + 0x80]", 60: "lea rsi, [rsp + 0x20]"})


def callers():
    """Enumerate direct E8/E9 edges in decodable .text FDEs, excluding embedded bytes."""
    check_abi()
    expected = [(base, pc, writer) for writer, (base, pc, _) in CALLERS.items()]
    expected += [(a, a+78, dest) for a, dest in ROOTS.items()] + [(DRAIN, DRAIN+362, RECORD)]
    wanted = {a for _, _, a in expected}
    starts, edges = sorted(r.idx), []
    address, blob = r.text["sh_addr"], r.text.data()
    for match in re.finditer(rb"[\xe8\xe9]", blob):
        off = match.start()
        if off+5 > len(blob):
            continue
        pc = address+off
        target = pc+5+struct.unpack_from("<i", blob, off+1)[0]
        if target not in wanted:
            continue
        i = bisect_right(starts, pc)-1
        if i < 0 or r.idx[starts[i]]["end"] < pc+5:
            continue
        a = starts[i]
        seq = r.decode(r.body(a))
        if sum(f.size for f in seq) != len(r.body(a)):
            continue
        if any(f.address == pc-a and f.mnemonic in ("call", "jmp") and f.size == 5 for f in seq):
            require(blob[off] == 0xE8, "direct call")
            edges.append((a, pc, target))
    require(edges == sorted(expected), "enumerated calls")
    return [dict(start=a, call=pc, destination=t) for a, pc, t in edges]
