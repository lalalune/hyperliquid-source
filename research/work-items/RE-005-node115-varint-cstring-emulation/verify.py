#!/usr/bin/env python3
"""RE-005: interpret node #115's u64 varint writer and owned CString converter for their Rust copies.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets authenticated ELF bytes of five complete FDEs.
Allocator, memcpy and fatal-allocation slots are hooks; their bodies are not claimed.

    python3 research/work-items/RE-005-node115-varint-cstring-emulation/verify.py           # re-derive and compare
    python3 research/work-items/RE-005-node115-varint-cstring-emulation/verify.py --write   # regenerate the rows
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

VARINT_ROWS = ROOT / "src/node115-varint-buffer-writer/tests/target_emulation.tsv"
CSTRING_ROWS = ROOT / "src/node115-command-construction/cstring/tests/target_emulation.tsv"
RESULT = PACKET / "verification.json"

WRITE, GROW, FINISH_GROW = 0x5822910, 0x5963A10, 0x5963650
CONVERT, FINALIZE = 0x141E960, 0x141E170
BODIES = {WRITE: 0x5822B90, GROW: 0x5963A9E, FINISH_GROW: 0x5963739, CONVERT: 0x141EADA, FINALIZE: 0x141E251}
ALLOC, REALLOC, FATAL, MEMCPY_SLOT = 0x6355830, 0x635A7A0, 0x141E264, 0x64DF508
SLOTS = {0x64DF480: ALLOC, 0x64DF588: REALLOC, 0x64DF498: FATAL, 0x64DF690: FINALIZE}
MEMCPY = x.MARK_BASE  # stands for the imported symbol; checked by name below

OUT, VEC, SOURCE, ARENA = (x.HEAP_BASE + n for n in (0x100, 0x200, 0x1000, 0x4000))
OK = 8  # result word the writer stores on success
SIGN_MIN = 1 << 63

VALUES = (0, 1, 250, 251, 252, 253, 254, 255, 256, 0x1234, 0xFFFF, 0x10000, 0x12345678, 0xFFFFFFFF,
          1 << 32, 0x0123456789ABCDEF, (1 << 64) - 1)
CAPACITIES = (*range(13), 16, 17)
LENGTHS = (*range(19), 23, 24, 25, 31, 32, 33, 34)


def import_name(image, slot):
    """Name of the symbol bound to a GLOB_DAT slot."""
    index, = [sym for at, kind, _, sym in image.relocations() if at == slot and kind == 6]
    name, = struct.unpack_from("<I", image.blob, image.named[".dynsym"]["offset"] + 24 * index)
    start = image.named[".dynstr"]["offset"] + name
    return image.blob[start:image.blob.index(b"\0", start)].decode()


class Rig(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = frozenset(BODIES)
        self.memory.statics.update(SLOTS)
        self.memory.statics[MEMCPY_SLOT] = MEMCPY
        self.slots = {ALLOC: self.alloc, REALLOC: self.realloc, FATAL: self.fatal, MEMCPY: self.memcpy}
        self.step_limit = 5000

    def begin(self, refuse):
        self.memory.reset(0x8000)
        self.requests, self.refuse, self.arena, self.sizes = [], refuse, ARENA, {}

    def take(self, size):
        self.requests.append(size)
        if len(self.requests) == self.refuse:
            return 0
        at, self.arena = self.arena, self.arena + (size + 31 & ~15)
        if self.arena > x.HEAP_BASE + 0x8000:
            raise x.Halt("hook arena exhausted")
        self.sizes[at] = size
        return at

    def alloc(self, m):
        m.regs[x.RAX] = self.take(m.regs[x.RDI])

    def realloc(self, m):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        at = self.take(size)
        if at:
            m.memory.copy(at, old, min(self.sizes[old], size))
        m.regs[x.RAX] = at

    def memcpy(self, m):
        m.memory.copy(m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX])
        m.regs[x.RAX] = m.regs[x.RDI]

    def fatal(self, m):
        raise x.Panicked((m.regs[x.RDI], m.regs[x.RSI]))


def prefix(length):
    return bytes(0xC0 + i & 0xFF for i in range(length))


def varint(rig, value, capacity, length, refuse):
    """One call on a real {capacity, pointer, length} vector. Returns the state the target leaves behind."""
    rig.begin(refuse)
    memory, data = rig.memory, 1
    if capacity:
        data, rig.arena = rig.arena, rig.arena + (capacity + 31 & ~15)
        rig.sizes[data] = capacity
        memory.put_bytes(data, prefix(length))
    for at, word in enumerate((capacity, data, length)):
        memory.write(VEC + 8 * at, 8, word)
    try:
        rig.run(WRITE, {x.RDI: OUT, x.RSI: VEC, x.RDX: value})
        if memory.read(OUT, 8) != OK:
            raise x.Halt("unexpected result word")
        outcome = "ok"
    except x.Panicked as stop:
        if stop.args[0] != (1, rig.requests[-1]):
            raise x.Halt("unexpected fatal arguments")
        outcome = "prefix" if memory.read(VEC + 16, 8) == length else "payload"
    capacity, data, length = (memory.read(VEC + 8 * at, 8) for at in range(3))
    return outcome, capacity, length, memory.bytes_at(data, length) if length else b"", tuple(rig.requests)


def varint_rows(rig):
    for value in VALUES:
        for capacity in CAPACITIES:
            for length in range(capacity + 1):
                refuse, growths = 0, None
                while growths is None or refuse <= growths:
                    outcome, cap, size, data, requests = varint(rig, value, capacity, length, refuse)
                    if growths is None:
                        growths = len(requests)
                    yield "\t".join(map(str, (value, capacity, length, refuse, outcome, cap, size,
                                              data.hex() or "-", ",".join(map(str, requests)) or "-")))
                    refuse += 1


def source(length, seed, zeros):
    data = bytearray((0x01, 0x80, 0xFF, 0x7F, 0x2F)[(i + seed) % 5] for i in range(length))
    for at in zeros:
        if isinstance(at, bool) or not 0 <= at < length:
            raise ValueError("zero offset out of range")
        data[at] = 0
    return bytes(data)


def cstring(rig, data, align, refuse=0):
    rig.begin(refuse)
    memory = rig.memory
    memory.put_bytes(SOURCE + align, data)
    try:
        rig.run(CONVERT, {x.RDI: OUT, x.RSI: SOURCE + align, x.RDX: len(data)})
    except x.Panicked as stop:
        if stop.args[0] != (1, rig.requests[-1]):
            raise x.Halt("unexpected fatal arguments")
        return "alloc", 0, b"", tuple(rig.requests)
    if memory.bytes_at(SOURCE + align, len(data)) != data:
        raise x.Halt("source modified")
    tag, pointer, length, position = (memory.read(OUT + 8 * at, 8) for at in range(4))
    if tag == SIGN_MIN:
        return "ok", 0, memory.bytes_at(pointer, length), tuple(rig.requests)
    if tag != rig.requests[0]:
        raise x.Halt("error capacity is not the request")
    return "nul", position, memory.bytes_at(pointer, length), tuple(rig.requests)


def cstring_rows(rig):
    for length in LENGTHS:
        for align in range(8):
            placements = [()] + [(at,) for at in range(length)]
            placements += [(at, length - 1) for at in range(0, length - 1, 5)]
            for zeros in placements:
                data = source(length, align, zeros)
                for refuse in (0, 1) if align == 0 and len(zeros) < 2 else (0,):
                    kind, position, out, requests = cstring(rig, data, align, refuse)
                    # The output is compared whole here and stored by its relation to the input.
                    relation = {data + b"\0": "input+00", data: "input", b"": "none"}.get(out, out.hex())
                    if kind == "alloc":
                        relation = "none"
                    elif kind == "nul" and out == data:
                        relation = "input"
                    yield "\t".join(map(str, (length, align, ",".join(map(str, zeros)) or "-", refuse, kind,
                                              position, relation, ",".join(map(str, requests)))))


HEADERS = {
    VARINT_ROWS: "value\tcapacity\tlength\trefuse\toutcome\tcapacity_after\tlength_after\tbytes\trequests",
    CSTRING_ROWS: "length\talign\tzeros\trefuse\toutcome\tposition\tbytes\trequests",
}
CONTROLS = (  # (address, original byte, replacement, rows affected or None when behavior is equal)
    (0x5822918, 0xFB, 0xFA, varint_rows),     # one-byte threshold
    (0x582295B, 0xFB, 0xFC, varint_rows),     # two-byte marker
    (0x5822969, 0x01, 0x00, varint_rows),     # payload spare comparison for two bytes
    (0x5822A74, 0x02, 0x01, None),            # two-byte growth request: max(8, 2 * capacity) always covers it
    (0x5963A53, 0x08, 0x04, varint_rows),     # minimum byte-vector capacity
    (0x141E9B6, 0x0F, 0x1F, None),            # short-scan limit: both scans find the same first zero
    (0x141E9C5, 0x00, 0x01, cstring_rows),    # short-scan comparison byte
    (0x141EA45, 0x00, 0x01, cstring_rows),    # alignment-head comparison byte
    (0x141EA65, 0x00, 0x01, cstring_rows),    # tail and refinement comparison byte
    (0x141EA2A, 0x10, 0x18, cstring_rows),    # word-scan stride
    (0x141E192, 0x00, 0x01, cstring_rows),    # finalizer terminator
)


def derive(image, patches=None):
    rig = Rig(image, patches)
    varints, strings = list(varint_rows(rig)), list(cstring_rows(rig))
    return {VARINT_ROWS: varints, CSTRING_ROWS: strings}, rig


def control(image, address, original, replacement, expected):
    if image.blob[image.offset(address)] != original:
        raise x.EvidenceError("control byte moved: %#x" % address)
    rig = Rig(image, {address: replacement})
    family = varint_rows if address > CONVERT + 0x1000 else cstring_rows
    baseline = expected[VARINT_ROWS if family is varint_rows else CSTRING_ROWS]
    changed, halted = 0, 0
    rows = family(rig)
    try:
        for want, got in zip(baseline, rows):
            changed += want != got
    except (x.Halt, x.EvidenceError, KeyError, IndexError):
        halted = 1
    return changed, halted


def render(path, rows):
    return HEADERS[path] + "\n" + "\n".join(rows) + "\n"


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
    if import_name(image, MEMCPY_SLOT) != "memcpy":
        raise x.EvidenceError("memcpy slot moved")
    rows, rig = derive(image)
    controls = []
    for address, original, replacement, family in CONTROLS:
        changed, halted = control(image, address, original, replacement, rows)
        if bool(changed or halted) != (family is not None):
            raise x.EvidenceError("control %#x: changed=%d halted=%d" % (address, changed, halted))
        controls.append({"va": hex(address), "from": original, "to": replacement,
                         "first_rows_changed": changed, "halted": bool(halted)})
    coverage = {}
    for start, end in BODIES.items():
        body = [row.va for row in x.decode_range(image, start, end)]
        missed = [hex(va) for va in body if va not in rig.seen]
        offset = image.offset(start)
        coverage[hex(start)] = {
            "end": hex(end), "sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest(),
            "instructions": len(body), "executed": len(body) - len(missed), "not_executed": missed}
    result = {"target_sha256": x.SHA256, "bodies": coverage, "controls": controls,
              "rows": {str(path.relative_to(ROOT)): {
                  "count": len(lines), "sha256": hashlib.sha256(render(path, lines).encode()).hexdigest()}
                  for path, lines in rows.items()}}
    text = json.dumps(result, indent=1) + "\n"
    if write:
        for path, lines in rows.items():
            path.write_text(render(path, lines))
        RESULT.write_text(text)
    else:
        for path, lines in rows.items():
            if path.read_text() != render(path, lines):
                raise x.EvidenceError("stored rows differ: %s" % path.name)
        if RESULT.read_text() != text:
            raise x.EvidenceError("stored result differs")
    for path, lines in rows.items():
        print("%s: %d rows" % (path.relative_to(ROOT), len(lines)))
    for start, row in coverage.items():
        print("%s: %d/%d instructions interpreted" % (start, row["executed"], row["instructions"]))
    print("controls: %d" % len(controls))


if __name__ == "__main__":
    main()
