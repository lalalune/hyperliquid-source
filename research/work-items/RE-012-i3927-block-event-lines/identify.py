"""Check the producer layout and separate equal compiler bodies in the three modes."""
from functools import lru_cache
import re

from families import DRAIN, FAMILIES, NEW, PAIRED, PUTS, ROLLS
from roles import FIELDS, FILL, q, r, require


@lru_cache(None)
def instructions(a):
    data = r.body(a)
    ops = r.decode(data)
    require(sum(i.size for i in ops) == len(data), "complete instruction stream")
    return ops


def calls(a):
    data = r.body(a)
    return {a+op.address:r.destination(data, a, op.address+1) for op in instructions(a)
            if op.mnemonic == "call" and op.size == 5 and op.bytes[0] == 0xE8}


def stack(a, site):
    """Recover the single-event extent from the five end-of-record stores before the call."""
    before = [op for op in instructions(a) if a+op.address < site]
    last = before[-1]
    require(last.address+last.size == site-a and last.op_str.startswith("rdx, "), "record argument")
    reg = last.op_str[5:] if last.mnemonic == "mov" else "rdx"
    start = next(op for op in reversed(before) if op.mnemonic == "lea" and op.op_str.startswith(reg+", [rsp + "))
    base = int(start.op_str.split(" + ")[1][:-1], 0)
    pattern = re.compile(r"(dword|qword) ptr \[rsp \+ (0x[0-9a-f]+)\], ")
    stores = []
    for op in before[-16:]:
        m = pattern.match(op.op_str)
        if op.mnemonic == "mov" and m:
            stores.append((int(m[2], 16)-base, 8 if m[1] == "qword" else 4))
    spans = sorted(stores[-5:])
    width = spans[0][0]
    cover = [v-width for off, n in spans for v in range(off,off+n)]
    require(cover == list(range(32)) and spans[0][1] == 8 and spans[1][0] == width+8,
            "one block number and two time fields")
    return base, width


def producer(slot, family):
    a = family.producer
    left, one, batch = family.sites
    require(left < one and (calls(a)[left], calls(a)[one], calls(DRAIN)[batch]) == family.rolling,
            "three recorder sites")
    base, width = stack(a, one)
    require(width == family.width, "producer event width")
    offset = 0x3B0+0xC8*slot
    before = [i for i in instructions(DRAIN) if batch-DRAIN-0x60 <= i.address < batch-DRAIN]
    require(any(op.mnemonic == "lea" and op.op_str == f"rdi, [rbx + {offset:#x}]" for op in before),
            "drain slot")
    require(before[-1].mnemonic == "lea" and before[-1].op_str == "rdx, [rsp + 0x10]", "drain record")
    return dict(stream=family.stream, producer=a, width=width, base=base, slot=offset,
                sites=list(family.sites), rolling=list(family.rolling), puts=list(family.puts),
                records=list(family.records), entries=list(family.entries))


@lru_cache(None)
def same_size(length):
    return sorted(a for a, record in r.idx.items() if record["end"]-a == length)


@lru_cache(None)
def candidates(raw, offsets):
    masked = {i for off in offsets for i in range(off,off+4)}
    require(len(masked) == 4*len(offsets) and min(masked) >= 0 and max(masked) < len(raw),
            "compiler operand range")
    require(all(raw[i] == 0 for i in masked), "compiler placeholder")
    keep = [i for i in range(len(raw)) if i not in masked]
    result = []
    for a in same_size(len(raw)):
        body = r.body(a)
        if all(body[i] == raw[i] for i in keep):
            result.append(a)
    return tuple(result)


def unique(sequence):
    items = list(sequence)
    require(len(items) == 1, "ambiguous route")
    return items[0]


def matching(options, positions, wanted):
    require(bool(positions), "missing role")
    return unique(b for b in options if all(calls(b).get(b+off-1) == wanted for off in positions))


def separate(sections):
    """Select the two header types from payloads, without consulting put's own call displacement."""
    evidence, census = [], {}
    for a,(raw,offsets) in sections.items():
        choices = candidates(raw, tuple(offsets))
        require(a in choices, "candidate absent")
        census[a] = choices

    def to(a, target):
        return [off for off, role in zip(sections[a][1], FIELDS[a], strict=True) if role == target]

    for i, family in enumerate(FAMILIES):
        where = producer(i, family)
        event, one, batch = family.records
        require(unique(census[event]) == event and unique(census[one]) == one, "distinct record bodies")
        for count, header, helper in zip((1, 2), (one, batch), family.entries, strict=True):
            slots = to(helper, event)
            require(len(slots) == count and matching(census[helper], slots, event) == helper, "event identity")
            require(matching(census[header], to(header, helper), helper) == header, "header identity")
            length = family.width if count == 1 else 24
            actual = [op.op_str for op in instructions(header) if op.op_str.startswith("rcx, [rbx + ")]
            require(actual == [f"rcx, [rbx + {length+d:#x}]" for d in (8,20,0)], "field order")
        # The caller and callee checks use opposite directions on the same release.
        # A direct put may be selected from its record call, or reached through
        # the rolling writer. Both must name the same unique placement.
        for roll, put, target in zip(family.rolling, family.puts, family.records, strict=True):
            chosen = matching(census[put], to(put, target), target)
            require(chosen == put == calls(roll)[roll+316], "two paths to put")
            require(matching(census[roll], to(roll, put), put) == roll, "rolling writer identity")
        evidence.append(where)
    require(unique(s for s,v in r.dyn.items() if v == 0x2EABB50) == q.HEX, "unique hex GOT slot")
    require(to(PAIRED, FILL) == [244] and to(PAIRED, q.HEX) == [116], "address and fill")
    require(set(census) == set(PUTS) | set(ROLLS) | set(NEW) |
            {x for f in FAMILIES for x in (*f.records, *f.entries)}, "selection set")
    counts = [dict(start=a, same_size=len(same_size(len(sections[a][0]))), matches=len(v))
              for a,v in sorted(census.items())]
    return dict(routes=evidence, populations=counts)
