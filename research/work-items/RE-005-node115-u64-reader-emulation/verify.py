#!/usr/bin/env python3
"""RE-005: interpret both node #115 copies of the u64 and four-u64 readers for their Rust reconstruction.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets authenticated ELF bytes of six complete FDEs.
No call is hooked: every callee reached is itself one of the six bodies.

    python3 research/work-items/RE-005-node115-u64-reader-emulation/verify.py           # re-derive and compare
    python3 research/work-items/RE-005-node115-u64-reader-emulation/verify.py --write   # regenerate the rows
"""
import argparse
import hashlib
import itertools
import json
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

ROWS = ROOT / "src/node115-gossip-rpc-request/reader/tests/target_emulation.tsv"
RESULT = PACKET / "verification.json"
HEADER = "words\tlimit\tcharged\tinput\toutcome\tconsumed\tcharged_after"

BODIES = {0x2CD7AC0: 0x2CD7BA5, 0x2CD7D90: 0x2CD7FAC, 0x5821250: 0x5821335, 0x5821540: 0x582171F,
          0x58225C0: 0x58226FC, 0x5822700: 0x582270E}
COPIES = ({1: 0x2CD7AC0, 4: 0x2CD7D90}, {1: 0x5821250, 4: 0x5821540})
SLOTS = {0x64E6C38: 0x58225C0, 0x64E6C40: 0x5822700, 0x64E7F78: 0x5822700}

OUT, STATE = x.HEAP_BASE + 0x100, x.HEAP_BASE + 0x200
END = x.HEAP_BASE + x.HEAP_SIZE  # inputs end here, so reading one byte past an input halts
TOP = (1 << 64) - 1
FREE = (None, 12345)


class Rig(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.memory.statics.update(SLOTS)
        self.real = frozenset(BODIES)
        self.step_limit = 2000

    def read_words(self, entry, words, limit, charged, data):
        """One call on a {mode, limit, pointer, length, charged} state. Returns outcome, consumed, charged."""
        memory = self.memory
        memory.reset(0x1000)
        start = END - len(data)
        memory.put_bytes(start, data)
        for at, word in enumerate((limit is not None, limit or 0, start, len(data), charged)):
            memory.write(STATE + 8 * at, 8, int(word))
        before = memory.bytes_at(STATE, 16)
        self.run(entry, {x.RDI: OUT, x.RSI: STATE})
        pointer, length, after = (memory.read(STATE + 8 * at, 8) for at in (2, 3, 4))
        if memory.bytes_at(STATE, 16) != before or memory.bytes_at(start, len(data)) != data:
            raise x.Halt("mode, limit or input modified")
        if pointer + length != END:
            raise x.Halt("cursor and length disagree")
        error = OUT
        if words == 4:
            failed, error = memory.read(OUT, 8), OUT + 8
            if failed not in (0, 1):
                raise x.Halt("unexpected outer tag")
        else:
            failed = memory.read(OUT, 1) != 18
        if not failed:
            values = [memory.read(OUT + 8 + 8 * at, 8) for at in range(words)]
            outcome = "ok:" + ",".join(map(str, values))
        else:
            tag = memory.read(error, 1)
            if tag == 0:
                outcome = "end:%d" % memory.read(error + 8, 8)
            elif tag == 2:
                outcome = "limit"
            elif tag == 3:
                outcome = "invalid:%d:%d" % (memory.read(error + 1, 1), memory.read(error + 2, 1))
            else:
                raise x.Halt("unexpected error tag %d" % tag)
        return outcome, pointer - start, after


def payload(count, seed=0):
    if isinstance(count, bool) or count < 0:
        raise ValueError("payload count must be non-negative")
    return bytes((0x81 + 0x17 * (i + seed)) & 0xFF for i in range(count))


def word(marker, seed=0):
    return bytes([marker]) + payload({251: 2, 252: 4, 253: 8}.get(marker, 0), seed)


def one_word_inputs():
    yield FREE, b""
    for marker in range(256):  # every marker, on both sides of the short-input limit
        for length in (1, 8, 9, 10):
            yield FREE, bytes([marker]) + payload(length - 1)
    for marker in (0, 250, 251, 252, 253, 254, 255):
        for length in range(2, 13):
            for context in (FREE, (100, 12)):
                yield context, bytes([marker]) + payload(length - 1)
    for marker, width in ((251, 2), (252, 4), (253, 8)):  # nonminimal and extreme payloads
        for body in (bytes(width), b"\xff" * width, b"\x01" + bytes(width - 1), bytes(width - 1) + b"\x80"):
            for tail in (0, 1, 9):
                yield FREE, bytes([marker]) + body + payload(tail)


def contexts(charge):
    yield None, 0
    yield None, TOP
    for limit in (0, charge - 1, charge, charge + 1, TOP - 1, TOP):
        for charged in (0, 1, charge, TOP - charge - 1, TOP - charge, TOP - charge + 1, TOP):
            yield limit, charged


def four_word_inputs():
    for markers in itertools.product((7, 251, 252, 253), repeat=4):
        data = b"".join(word(marker, at) for at, marker in enumerate(markers))
        for tail in (0, 1, 9):
            yield FREE, data + payload(tail)
    for markers in ((1, 2, 3, 4), (253,) * 4, (251, 7, 253, 252), (252, 253, 8, 251)):
        data = b"".join(word(marker, at) for at, marker in enumerate(markers))
        for length in range(len(data)):  # truncation at every byte
            for context in (FREE, (32, 0)):
                yield context, data[:length]
    for at in range(4):  # an invalid marker at every position, on the short and long routes
        for before in (7, 253):
            for marker in (254, 255):
                for tail in (0, 7, 8, 20):
                    for context in (FREE, (40, 8)):
                        yield context, word(before) * at + bytes([marker]) + payload(tail)


def cases():
    for words, inputs in ((1, one_word_inputs), (4, four_word_inputs)):
        seen = set()
        samples = (b"", b"\x05", word(253) * 4 + b"\x09", b"\x01\x02\xfe")
        swept = ((context, data) for context in contexts(8 * words) for data in samples)
        for (limit, charged), data in itertools.chain(inputs(), swept):
            if (limit, charged, data) not in seen:
                seen.add((limit, charged, data))
                yield words, limit, charged, data


def rows(rig, copy):
    for words, limit, charged, data in cases():
        result = rig.read_words(copy[words], words, limit, charged, data)
        yield "\t".join(map(str, (words, "-" if limit is None else limit, charged, data.hex() or "-", *result)))


CONTROLS = (  # (address, original, replacement, copy, whether any row may change)
    (0x2CD7ACD, 0xF7, 0xF8, 0, True),    # one-word overflow bound
    (0x2CD7AD7, 0x08, 0x04, 0, True),    # one-word charge
    (0x2CD7AF0, 0x08, 0x07, 0, True),    # short-input limit
    (0x2CD7DAD + 3, 0xDF, 0xE0, 0, True),   # four-word overflow bound
    (0x2CD7DBB + 3, 0x20, 0x18, 0, True),   # four-word charge
    (0x2CD7DDE + 3, 0x18, 0x20, 0, True),   # first returned charge
    (0x2CD7EAD + 3, 0xF8, 0xF0, 0, True),   # last returned charge
    (0x582125D, 0xF7, 0xF8, 1, True),    # the same operands in the second copy
    (0x5821267, 0x08, 0x04, 1, True),
    (0x5821280, 0x08, 0x07, 1, True),
    (0x582155D + 3, 0xDF, 0xE0, 1, True),
    (0x582156B + 3, 0x20, 0x18, 1, True),
    (0x582158E + 3, 0x18, 0x20, 1, True),
    (0x5821653 + 3, 0xF8, 0xF0, 1, True),
    (0x582128D, 0xFB, 0xFA, 1, True),    # first payload marker, long route
    (0x58225E3, 0xFB, 0xFA, 1, True),    # first payload marker, short route
    (0x58225D4, 0xFF, 0xFE, 1, True),    # marker committed before classification
    (0x582262E, 0x03, 0x04, 1, True),    # reported two-byte width
    (0x58226D0, 0x03, 0x02, 1, True),    # short-route expected field
    (0x5821309, 0x02, 0x03, 1, True),    # long-route expected field
    (0x58212F9, 0xD2, 0xC0, 1, True),    # EDX left nonzero: payloads become big-endian
)


def control(image, baseline, address, original, replacement, copy):
    if image.blob[image.offset(address)] != original:
        raise x.EvidenceError("control byte moved: %#x" % address)
    changed, halted = 0, False
    try:
        for want, got in zip(baseline, rows(Rig(image, {address: replacement}), COPIES[copy])):
            changed += want != got
    except (x.Halt, x.EvidenceError):
        halted = True
    return changed, halted


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    image = x.load_image()
    for start, end in BODIES.items():
        if image.exact_fde(start) != (start, end):
            raise x.EvidenceError("FDE moved: %#x" % start)
    relative = image.relative()
    if any(relative.get(slot) != target for slot, target in SLOTS.items()):
        raise x.EvidenceError("slot binding moved")
    rigs = [Rig(image) for _ in COPIES]
    lines, second = (list(rows(rig, copy)) for rig, copy in zip(rigs, COPIES))
    if lines != second:
        raise x.EvidenceError("the two compiled copies disagree")
    seen = rigs[0].seen | rigs[1].seen
    if any(not any(start <= va < end for start, end in BODIES.items()) for va in seen):
        raise x.EvidenceError("interpretation left the six bodies")
    controls = []
    for address, original, replacement, copy, differs in CONTROLS:
        changed, halted = control(image, lines, address, original, replacement, copy)
        if bool(changed or halted) != differs:
            raise x.EvidenceError("control %#x: changed=%d halted=%d" % (address, changed, halted))
        controls.append({"va": hex(address), "from": original, "to": replacement,
                         "rows_changed": changed, "halted": halted})
    coverage = {}
    for start, end in BODIES.items():
        body = [row.va for row in x.decode_range(image, start, end)]
        missed = [hex(va) for va in body if va not in seen]
        offset = image.offset(start)
        coverage[hex(start)] = {
            "end": hex(end), "sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest(),
            "instructions": len(body), "executed": len(body) - len(missed), "not_executed": missed}
    table = HEADER + "\n" + "\n".join(lines) + "\n"
    result = {"target_sha256": x.SHA256, "bodies": coverage, "controls": controls,
              "rows": {"path": str(ROWS.relative_to(ROOT)), "count": len(lines),
                       "sha256": hashlib.sha256(table.encode()).hexdigest()}}
    text = json.dumps(result, indent=1) + "\n"
    if write:
        ROWS.write_text(table)
        RESULT.write_text(text)
    elif ROWS.read_text() != table or RESULT.read_text() != text:
        raise x.EvidenceError("stored rows or result differ")
    print("%s: %d rows, equal in both copies" % (ROWS.relative_to(ROOT), len(lines)))
    for start, row in coverage.items():
        print("%s: %d/%d instructions interpreted" % (start, row["executed"], row["instructions"]))
    print("controls: %d" % len(controls))


if __name__ == "__main__":
    main()
