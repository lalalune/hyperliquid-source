#!/usr/bin/env python3
"""RE-010: interpret how node #115 turns the text of a borrow-lend reserve vote into stored integers.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets the three vote_global.rs handlers from entry to
return, with the target's own text parsers, decimal arithmetic, conversions and price lookup below them. Allocation,
memcpy and error drop glue are hooks, and so is the reserve operation, which records the patch it is given.

    python3 research/work-items/RE-010-node115-reserve-vote-text/verify.py           # re-derive and compare
    python3 research/work-items/RE-010-node115-reserve-vote-text/verify.py --write   # regenerate the rows
"""
import argparse
import hashlib
import importlib.util
import json
import random
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SPEC = importlib.util.spec_from_file_location(
    "reserve_upsert_115", PACKET.parent / "RE-010-node115-bole-reserve-upsert/verify.py")
upsert = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(upsert)
words, NICHE, MAX = upsert.words, upsert.NICHE, upsert.MAX

TESTS = ROOT / "src/exchange/tests/data"
VOTE_ROWS, BOUND_ROWS = TESTS / "reserve_votes.tsv", TESTS / "reserve_vote_bounds.tsv"
RESULT = PACKET / "verification.json"
HEADERS = {VOTE_ROWS: "token\ttokens\tpairs\tprices\tcaps\tltv\tcurve\tlow\thigh\tresult",
           BOUND_ROWS: "token\ttokens\tpairs\ttext\treserve_bound\tother_bound"}

HANDLERS = (0x28CD7A0, 0x538CD30, 0x5397B50)
BOUND, OTHER_BOUND, LTV, CURVE, FRACTION, PARSE, SCALE, PRICE = (
    0x46C7F50, 0x46C8670, 0x4215700, 0x4493270, 0x42151F0, 0x43099F0, 0x421E9D0, 0x3C48800)
BODIES = (BOUND, OTHER_BOUND, LTV, CURVE, FRACTION, PARSE, SCALE, PRICE)
DROPS = (0x46EC470, 0x3D57B80, 0x42320D0, 0x44E0810)  # error drop glue, taking a tagged result
PANICS = {0x64DF830: "unwrap", 0x64DF620: "index", 0x64DF848: "subtract"}
SLOTS = {0x64E4E60: PARSE, 0x64E6468: SCALE, 0x64E6BD0: LTV, 0x64E6BD8: OTHER_BOUND, 0x64E6BF0: CURVE,
         0x64E6BF8: BOUND, 0x64E6C00: PRICE, 0x64E6C08: upsert.UPSERT, 0x64E95C0: 0x5C44210, 0x64E0048: 0x16876B0}
TEXT_DROPS = (0x29326A0, 0x53DBA90)  # free the four curve strings
OK, USED = 0x1A2, 0x10000
OUT, VOTE, TEXT, STATE, ARENA = (x.HEAP_BASE + n for n in (0x80, 0x100, 0x200, 0x400, 0x1000))
META = STATE + 0x90
PRICE_NODE = (0, 8, 0x60, 8, 0xB8, 0xC0)
CLOCK = (0x0FD5A123, 40271, 987654321)


def closure(image, starts, hooks):
    """Every function reached by a direct call, a tail jump or a call through a relocated slot, except the hooks."""
    relative, found, todo = image.relative(), set(), list(starts)
    while todo:
        start = todo.pop()
        if start in found or start in hooks:
            continue
        try:
            end = image.exact_fde(start)[1]
            body = list(x.decode_range(image, start, end))
        except x.EvidenceError:  # panic machinery the interpreter does not model; calling it stops the run
            continue
        found.add(start)
        for row in body:
            target = row.target if row.op in ("call", "jmp") else None
            if row.op in ("calli", "jmpi") and row.a[0] == "m" and row.a[1:3] == (None, None):
                target = relative.get(row.a[4])
            if target is not None and not start <= target < end:
                todo.append(target)
    return frozenset(found)


UNWIND = 0x63F0A50


class Rig(upsert.Rig):
    closures = None

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.step_limit = 400000
        relative = image.relative()
        drop = {at: (lambda m: None) for at in DROPS}
        self.calls = dict(drop)
        self.slots.update(drop)
        self.slots[upsert.UPSERT] = self.receive
        for slot, name in PANICS.items():
            self.slots[relative[slot]] = self.panic(name)
        if Rig.closures is None:
            Rig.closures = closure(image, (*BODIES, *TEXT_DROPS), {*self.slots, UNWIND})
        self.real = Rig.closures

    def step(self, row):
        """Adds the 32-bit unsigned multiply, which the shared interpreter refuses."""
        if row.op != "mul" or row.width != 4:
            return super().step(row)
        product = self.get(row.a, 4) * (self.regs[x.RAX] & x.MASK[4])
        self.regs[x.RAX], self.regs[x.RDX] = product & x.MASK[4], product >> 32
        self.cf = self.of = product >> 32 != 0
        self.unsupported_flags.difference_update(("cf", "of"))
        self.unsupported_flags.update(("zf", "sf", "pf"))
        return row.next

    @staticmethod
    def panic(name):
        def hook(m):
            raise x.Panicked(name)
        return hook

    def receive(self, m):
        if [m.regs[r] for r in (x.RDI, x.RSI, x.RDX)] != [STATE + 0x6C8, self.token, META]:
            raise x.Halt("unexpected operation arguments")
        self.received = m.memory.bytes_at(m.regs[x.RCX], 0xAC)
        m.regs[x.RAX] = self.answer

    def string(self, text):
        """An owned string {capacity, pointer, length}; None is the niche in the capacity."""
        if text is None:
            return words(NICHE, 0x7777, 0x7777)
        data = text.encode()
        if not data:
            return words(0, 1, 0)
        at = self.take(len(data) + 3)
        self.memory.put_bytes(at, data)
        return words(len(data) + 3, at, len(data))

    def place_meta(self, tokens, pairs):
        memory = self.memory
        pair_at, token_at = self.take(32 * len(pairs)), self.take(0x158 * len(tokens))
        for at, pair in enumerate(pairs):
            memory.put_bytes(pair_at + 32 * at, words(*pair))
        for at, (size, wei, spots) in enumerate(tokens):
            row = token_at + 0x158 * at
            listed = self.take(8 * len(spots)) if spots else 8
            if spots:
                memory.put_bytes(listed, words(*spots))
            memory.write(row + 0x48, 1, size)
            memory.write(row + 0x49, 1, wei)
            memory.put_bytes(row + 0x58, words(listed, len(spots)))
        memory.put_bytes(META, words(len(pairs), pair_at, len(pairs), len(tokens), token_at, len(tokens)))

    def finish(self, kept):
        if set(self.live) != kept:
            raise x.Halt("the strings were not all freed")

    def bound(self, entry, token, tokens, pairs, text):
        self.begin()
        self.place_meta(tokens, pairs)
        kept = set(self.live)
        self.memory.put_bytes(TEXT, self.string(text))
        try:
            self.run(entry, {x.RDI: OUT, x.RSI: TEXT, x.RDX: token, x.RCX: META})
        except x.Panicked as stop:
            return "panic:%s" % stop
        self.finish(kept)
        tag = self.memory.read(OUT, 2)
        return change(*struct.unpack("<2Q", self.memory.bytes_at(OUT + 8, 16))) if tag == OK else str(tag)

    def vote(self, entry, case, answer, layout):
        token, tokens, pairs, prices, caps, ltv, curve, low, high = case
        self.begin()
        memory, self.token, self.answer, self.received = self.memory, token, answer, None
        self.place_meta(tokens, pairs)
        memory.put_bytes(STATE + 0x60, struct.pack("<3I", *CLOCK))
        entries = [words(*price) for price in sorted(prices.items())]
        if layout:
            self.ring(META + 0x288, entries, 16, 4, 3)
        else:
            self.tree(META + 0x288, entries, PRICE_NODE)
        kept = set(self.live)
        vote = b"".join(words(cap is not None, 0x7777 if cap is None else cap) for cap in caps) + self.string(ltv)
        vote += b"".join(map(self.string, curve)) if curve else words(NICHE, *(0x7777,) * 11)
        vote += self.string(low) + self.string(high) + words(token)
        memory.put_bytes(VOTE, vote)
        try:
            self.run(entry, {x.RDI: OUT, x.RSI: VOTE, x.RDX: STATE})
        except x.Panicked as stop:
            return "panic:%s" % stop
        self.finish(kept)
        tag = memory.read(OUT, 2)
        if self.received is None:
            if tag == OK:
                raise x.Halt("success without the operation")
            # Only the handler's own range check writes the payload of 0xfa. When the bound conversion finds no
            # pair it leaves the payload unset, and the handler copies whatever its buffer held.
            known = token >= len(tokens)
            if tag == 0xFA and known and memory.read(OUT + 8, 8) != token:
                raise x.Halt("unexpected payload")
            return {0xFA: "250:%s" % (token if known else "-"),
                    0xF1: "241:%d" % memory.read(OUT + 2, 1)}.get(tag, str(tag))
        if (tag, memory.read(OUT + 2, 1)) != ((OK, x.STACK_MARK) if answer == upsert.ACCEPTED else (0xF1, 0x0C)):
            raise x.Halt("the operation's result was not reported")
        return received_text(self.received)


def change(tag, value):
    if tag > 2:
        raise x.Halt("unexpected change tag")
    return ("-", "clear", str(value))[tag]


def received_text(data):
    f = struct.unpack("<20Q3I", data)
    if f[0] > 1 or any(f[at] > 1 for at in range(5, 13, 2)):
        raise x.Halt("unexpected option tag")
    return ",".join(("/".join(map(str, f[1:5])) if f[0] else "-",
                     *(str(f[at + 1]) if f[at] else "-" for at in range(5, 13, 2)),
                     *(change(f[at], f[at + 1]) for at in range(13, 19, 2)), *map(str, f[19:])))


# Token 5 lists a pair quoted in token 3 before its USDC pair; token 6 lists only a pair of token 7; 4 lists none.
TOKENS = ((8, 8, ()), (0, 5, (0,)), (2, 8, (3, 1)), (1, 4, ()), (3, 9, ()), (4, 10, (2, 4)), (6, 12, (5,)), (8, 8, (5,)))
PAIRS = ((1, 0), (2, 0), (5, 3), (2, 3), (5, 0), (7, 0))


def with_quote(wei):
    return ((8, wei, ()), *TOKENS[1:])


NUMBERS = ("0", "0.0", "-0", "-0.0", "0e5", "1", "1.", ".5", "+1", "-1", "-0.00000001", "0.00005", "0.00015", "0.00025", "0.00004999",
           "0.00005001", "123.456789", "1.23e3", "1E-4", "1e-30", "1e-29", "5e-324", "1e28", "1e29", "1e300", "nan", "inf",
           "-inf", "infinity", "", " 1", "1 ", "1_000", "_1", "1__0", "1,5", "abc", "0x10", "1.2.3", "1e", "\u0661",
           "922337203685477.5805", "922337203685477.5806", "922337203685477.5807", "922337203685477.58064", "922337203685477.58065",
           "9223372036854775806", "9223372036854775807", "79228162514264337593543950335", "79228162514264337593543950336",
           "0.1234567890123456789012345678", "0.12345678901234567890123456789", "7.9228162514264337593543950335",
           "7.9228162514264337593543950336", "0." + "0" * 98, "0." + "0" * 99, "1" * 100, "1" * 101, "0" * 99 + "7", "1." + "0" * 98)
FRACTIONS = ("0", "0.0", "-0", "-0.1", "0.19999999999999", "0.199999999999999", "0.2", "0.20000000000001", "0.200000000000001", "0.3",
             "0.49999999999999", "0.5", "0.50000000000001", "0.99999999999999", "1", "1.00", "1.00000000000001", "2", "5e-1", "3e-1",
             "92233.72036854775806", "92233.72036854775807", "1e28", "nan", "", "x", "0." + "3" * 14, "0." + "3" * 15, "1" * 101,
             "0.25" + "0" * 96, "0.25" + "0" * 97)
KEEP = (None,) * 4
CURVES = (("0", "1", "0.5", "0.8"), ("0.1", "0.3", "0.2", "0.9"))


def vote_cases():
    def case(token=5, tokens=TOKENS, prices=None, caps=KEEP, ltv=None, curve=None, low=None, high=None, pairs=PAIRS):
        return token, tokens, pairs, {5: 777, 1: 3} if prices is None else prices, caps, ltv, curve, low, high

    yield case()
    for token in (*range(9), MAX):
        yield case(token=token)
        yield case(token=token, prices={})
        yield case(token=token, ltv="0.5", curve=CURVES[0], low="1.5", high="0")
    for size in (2, 9, 23):  # a one-leaf price tree and two larger ones
        yield case(prices={key: 1000 + key for key in range(size)})
        yield case(prices={key + (key > 4): 1000 + key for key in range(size)})
    for text in FRACTIONS:
        yield case(ltv=text)
        for at in range(4):
            yield case(curve=tuple(text if at == i else part for i, part in enumerate(CURVES[0])))
    for curve in (("0.2", "0.2", "0.2", "1"), ("0.3", "0.3", "0.2", "1"), ("0.1", "0.1", "0.2", "1"), ("0.2", "3", "0.2", "0"),
                  ("3", "5", "4", "1"), ("0", "0", "0", "0"), CURVES[1]):
        yield case(curve=curve)
    for low, high in ((None, "2"), ("2", None), ("2", "3"), ("3", "2"), ("0", "0"), ("0", "2"), ("2", "0"), ("x", "0" * 101),
                      ("0" * 101, "x"), ("2", "x"), ("-1", "x"), ("2", "-1"), ("2", "0" * 101)):
        for token in (0, 2, 4, 5):
            yield case(token=token, low=low, high=high)
    limit = MAX // 20
    for at in range(4):
        for cap in (0, limit - 1, limit, MAX):
            yield case(caps=tuple(cap if i == at else None for i in range(4)))
    yield case(caps=(1, 2, 3, 4), ltv="0.65", curve=CURVES[1], low="0", high="12.5")
    # Two faults at once: which one is reported gives the order of the steps.
    faults = ({"token": 8}, {"ltv": "x"}, {"ltv": "0.1"}, {"curve": ("0", "x", "0", "0")}, {"curve": ("0", "2", "3", "0")},
              {"caps": (limit, None, None, None)}, {"low": "x"}, {"high": "0" * 101})
    for first in faults:
        for second in faults:
            if not first.keys() & second.keys():
                yield case(**first, **second)
    for wei, token in ((3, 5), (4, 5), (23, 5), (24, 5)):  # 10^19 is the last usable factor; below zero panics
        yield case(tokens=with_quote(wei), token=token, low="0.0000000000000001")
    yield case(tokens=with_quote(3), low="0")


def bound_cases():
    yield 5, TOKENS, PAIRS, None
    for text in NUMBERS:
        for token in (0, 2, 5):
            yield token, TOKENS, PAIRS, text
    for token in (1, 3, 4, 6, 7, 8, MAX):
        for text in ("0", "1.5"):
            yield token, TOKENS, PAIRS, text
    rng = random.Random(115)
    for _ in range(400):
        digits = "".join(rng.choice("0123456789") for _ in range(rng.randrange(1, 32)))
        at = rng.randrange(len(digits) + 1)
        text = digits[:at] + rng.choice(("", ".")) + digits[at:]
        yield rng.choice((2, 5, 6)), TOKENS, PAIRS, text + rng.choice(("", "", "", "e-3", "e5", "e-20"))
    for wei in (3, 4, 12, 22, 23, 24, 255):
        for text in ("1", "0.5", "0.0000000001", "7922816251426433759.35", "922337203685477580.6"):
            yield 5, with_quote(wei), PAIRS, text
    yield 5, TOKENS, PAIRS[:2], "1"  # the listed pair does not exist
    yield 5, TOKENS, (*PAIRS[:4], (9, 0)), "1"  # the pair's base token does not exist


def tokens_text(tokens):
    return " ".join("%d/%d/%s" % (size, wei, "+".join(map(str, spots)) or "-") for size, wei, spots in tokens)


def pairs_text(pairs):
    return " ".join("%d/%d" % pair for pair in pairs)


def quoted(text):
    return "none" if text is None else json.dumps(text, ensure_ascii=False)


def vote_rows(rig):
    for case in vote_cases():
        token, tokens, pairs, prices, caps, ltv, curve, low, high = case
        runs = ((upsert.ACCEPTED, 0), (upsert.REJECTED, 1))
        found = {rig.vote(entry, case, *run) for entry in HANDLERS for run in (runs if len(prices) <= 4 else runs[:1])}
        if len(found) != 1:
            raise x.EvidenceError("handlers disagree: %s" % found)
        yield "\t".join((str(token), tokens_text(tokens), pairs_text(pairs),
                         " ".join("%d/%d" % price for price in sorted(prices.items())) or "-",
                         " ".join("-" if cap is None else str(cap) for cap in caps), quoted(ltv),
                         " ".join(map(quoted, curve)) if curve else "none", quoted(low), quoted(high), *found))


def bound_rows(rig):
    for token, tokens, pairs, text in bound_cases():
        results = [rig.bound(entry, token, tokens, pairs, text) for entry in (BOUND, OTHER_BOUND)]
        yield "\t".join((str(token), tokens_text(tokens), pairs_text(pairs), quoted(text), *results))


FAMILIES = {VOTE_ROWS: vote_rows, BOUND_ROWS: bound_rows}
CONTROLS = (  # (address of the changed byte, original, replacement, rows it must affect)
    (0x46C7F8F + 3, 0x65, 0x64, BOUND_ROWS),  # text length limit
    (0x46C8008 + 2, 0xFF, 0xF6, BOUND_ROWS),  # token 0 shortcut
    (0x46C806E + 4, 0x08, 0x00, BOUND_ROWS),  # which side of the pair must be token 0
    (0x46C80BB + 5, 0x49, 0x48, BOUND_ROWS),  # quote decimals
    (0x46C80C8 + 4, 0x48, 0x49, BOUND_ROWS),  # base decimals
    (0x46C80E3 + 1, 0x02, 0x00, BOUND_ROWS),  # rounding mode
    (0x46C87E9 + 1, 0x02, 0x00, BOUND_ROWS),  # rounding mode in the other conversion
    (0x421571E + 8, 0x00, 0x01, VOTE_ROWS),  # upper LTV limit
    (0x421574A + 1, 0x87, 0x83, VOTE_ROWS),  # strict comparison with the minimum LTV
    (0x4493618, 0x77, 0x73, VOTE_ROWS),  # optimal utilization of exactly one
    (0x4493625 + 1, 0x97, 0x93, VOTE_ROWS),  # base rate against the kink rate
    (0x449362B + 1, 0x97, 0x93, VOTE_ROWS),  # kink rate against the maximum rate
    (0x421520B + 3, 0x40, 0x41, VOTE_ROWS),  # LTV and rate scale
    (0x28D649C + 1, 0x83, 0x87, VOTE_ROWS),  # token range in the first handler
    (0x28D7CD5 + 4, 0x98, 0x88, VOTE_ROWS),  # where the first handler stores the lower bound
)


def control(image, address, original, replacement, path, baseline):
    if image.blob[image.offset(address)] != original:
        raise x.EvidenceError("control byte moved: %#x holds %#x" % (address, image.blob[image.offset(address)]))
    changed, stopped = 0, False
    try:
        for want, got in zip(baseline, FAMILIES[path](Rig(image, {address: replacement}))):
            changed += want != got
    except (x.Halt, x.EvidenceError, ValueError, KeyError):
        stopped = True
    if not changed and not stopped:
        raise x.EvidenceError("control %#x has no effect" % address)
    return {"va": hex(address), "from": original, "to": replacement, "rows_changed": changed, "stopped": stopped}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    image = x.load_image()
    relative = image.relative()
    if any(relative.get(slot) != target for slot, target in SLOTS.items()):
        raise x.EvidenceError("slot binding moved")
    rig = Rig(image)
    rows = {path: list(family(rig)) for path, family in FAMILIES.items()}
    tables = {path: HEADERS[path] + "\n" + "\n".join(lines) + "\n" for path, lines in rows.items()}
    controls = [control(image, *row, rows[row[3]]) for row in CONTROLS]
    bodies = {}
    for start in (*HANDLERS, *BODIES):
        start, end = image.exact_fde(start)
        offset = image.offset(start)
        seen = sorted(va for va in rig.seen if start <= va < end)
        bodies[hex(start)] = {"end": hex(end), "executed": len(seen),
                              "sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest()}
        if start in BODIES:
            body = [row.va for row in x.decode_range(image, start, end)]
            bodies[hex(start)].update(instructions=len(body), not_executed=[hex(va) for va in body if va not in rig.seen])
    result = {"target_sha256": x.SHA256, "bodies": bodies, "controls": controls,
              "functions_below": sum(1 for start in Rig.closures if start not in BODIES and start in rig.seen),
              "rows": {str(path.relative_to(ROOT)): {"count": len(rows[path]),
                                                     "sha256": hashlib.sha256(table.encode()).hexdigest()}
                       for path, table in tables.items()}}
    text = json.dumps(result, indent=1) + "\n"
    if write:
        TESTS.mkdir(exist_ok=True)
        for path, table in tables.items():
            path.write_text(table)
        RESULT.write_text(text)
    elif RESULT.read_text() != text or any(path.read_text() != table for path, table in tables.items()):
        raise x.EvidenceError("stored rows or result differ")
    for path, lines in rows.items():
        print("%s: %d rows" % (path.relative_to(ROOT), len(lines)))
    for start, body in bodies.items():
        print("%s: %d%s instructions interpreted" % (start, body["executed"], "/%d" % body["instructions"]
                                                     if "instructions" in body else ""))
    print("controls: %d, all effective" % len(controls))


if __name__ == "__main__":
    main()
