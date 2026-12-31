#!/usr/bin/env python3
"""Instruction-model differential. The ELF and the relocatable body are data only."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
PACKETS = HERE.parent
LOWER = PACKETS / "RE-007-i3916-margin-table-writer-lower"
MIDDLE = PACKETS / "RE-007-risk-margin-vec-writer"
spec = importlib.util.spec_from_file_location(
    "machine", PACKETS / "RE-004-i3908-spot-amount-text-to-units/emulate.py")
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)
X = driver.X

STARTS = (0x274E900, 0x38B60E0, 0x4D71B30)
MODEL = 0x11000000
LITERAL = MODEL + 0x1000
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OBJECT_SHA = "f0467b3a4810b391face3cbc4389ac49ed89c5987c029200c3e61b1b107d3425"
BASE = X.HEAP_BASE + 0x2C0000
ARG, DESC, TIERS = BASE, BASE + 0x100, BASE + 0x2000
WRITER, OUT = BASE + 0x9000, BASE + 0xA000
S = 1 << 63
MAX = 2 * S - 1
FAIL = ("description", "tiers", "token")


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check_manifest():
    root = HERE.parents[2]
    names = [HERE / s for s in ("README.md", "cases.tsv", "offline.log", "verify.py")]
    names.append(root / "src/node115-risk-margin-table-serde/tests/vec_writer_115.rs")
    expected = "".join(
        f"{digest(path.read_bytes())}  {path.relative_to(root).as_posix()}\n" for path in names
    )
    need((HERE / "MANIFEST.sha256").read_bytes() == expected.encode(), "writer evidence manifest")


def inputs(image, va):
    record = MIDDLE / "records.json" if va == STARTS[1] else LOWER / f"records-{va:x}.json"
    expected = {
        0x274E900: "1085245db0c5de067b43436a2dd52406d3c5cf1b4973d2fc6abca89f0a2e4921",
        0x38B60E0: "60e31f1cbdb3674125a58a5df741903980448e6687dab88663fbbe18fd3c13f3",
        0x4D71B30: "c2f8679ac37b52fade5ff01097629f56ae6e55dc26ab0f4d5eaf58a12c81eaa3",
    }
    raw = record.read_bytes()
    need(digest(raw) == expected[va], "binding digest")
    row = json.loads(raw)
    need((row["start"], row["end"]) == image.exact_fde(va) == (va, va+1263), "writer extent")
    start = image.offset(va)
    target = image.blob[start:start+1263]
    need(digest(target) == row["target_body_sha256"], "writer digest")
    code = bytearray((LOWER / "writer.bin").read_bytes())
    need(len(code) == 1263 and digest(code) == row["source_body_sha256"] == OBJECT_SHA, "compiler body")
    calls = {}
    for rel in row["bindings"]:
        pos, other = rel["source"], rel["target"]
        need(other == {827: 803, 858: 834}.get(pos, pos), "operand position")
        dst = int(rel["destination"], 16)
        need(va+other+4+struct.unpack_from("<i", target, other)[0] == dst, "peer destination")
        need(pos not in calls and code[pos:pos+4] == bytes(4) and rel["addend"] == -4, "object field")
        calls[pos] = dst
        # Only fill the compiler's own fields. In particular, do not move
        # the two releases, copy any target instructions or change a branch.
        struct.pack_into("<i", code, pos, (LITERAL if pos == 716 else dst) - (MODEL+pos+4))
    need(len(calls) == 26 and calls[291] == 0x3D70FD0, "bindings")
    return calls, bytes(code)


def machine(image, code, patches=None):
    m = driver.build_machine(image, patches)
    need(image.relative()[0x64DF588] == 0x635A7A0, "reallocation slot")
    read, locate = m.read_code, m.memory.locate
    literal = b"collateral_token"

    def text(va, size):
        if MODEL <= va < MODEL+len(code):
            return code[va-MODEL:va-MODEL+size]
        return read(va, size)

    def memory(va, size):
        if LITERAL <= va and va+size <= LITERAL+len(literal):
            return literal, va-LITERAL
        return locate(va, size)

    m.raw_step = m.step
    m.read_code, m.memory.locate = text, memory
    return m


def install(m, calls, fail, entry):
    # Track exact live allocations, including reallocations of the output.
    live, log, hit = {}, [], []

    def alloc(mm):
        size = mm.regs[X.RDI]
        mm.arena.malloc(mm)
        ptr = mm.regs[X.RAX]
        need(size > 0 and ptr not in live and ptr + size <= BASE, "invalid allocation")
        live[ptr] = size
        log.append(("alloc", ptr, size))

    def realloc(mm):
        old, size = mm.regs[X.RDI], mm.regs[X.RSI]
        previous = live.pop(old)
        data = mm.memory.bytes_at(old, min(size, previous))
        mm.regs[X.RDI] = size
        alloc(mm)
        mm.memory.put_bytes(mm.regs[X.RAX], data)
        log[-1] = ("grow", old, mm.regs[X.RAX], size)

    def free(mm):
        ptr, size, flags = (mm.regs[r] for r in (X.RDI, X.RSI, X.RDX))
        need(flags == 0 and live.pop(ptr) == size, "sized release")
        log.append(("free", ptr, size))

    def refusal(mm):
        hit.append(fail)
        if fail == "description":
            mm.regs[X.RAX], mm.regs[X.RDX], mm.keep_rdx = 1, 0x1234, True
        elif fail == "tiers":
            mm.memory.put_bytes(mm.regs[X.RDI], struct.pack("<3Q", S+1, 0x5678, 0x9ABC))
        else:
            mm.memory.put_bytes(mm.regs[X.RDI], struct.pack("<2Q", 1, 0xDEF0))
    m.calls.update({driver.MALLOC: alloc, 0x635A7A0: realloc, driver.SDALLOCX: free})
    # The token helper also writes integers in the nested tiers. Intercept
    # exactly one direct call from this writer, never all calls to a helper.
    step = m.raw_step
    if fail:
        pos = (516, 629, 743)[FAIL.index(fail)]

        def one_call(row):
            if row.va != entry + pos - 1:
                return step(row)
            dst = calls[pos]
            need(row.op == "call" and row.target == dst and dst not in m.calls, "field call")
            m.calls[dst] = refusal
            try:
                return step(row)
            finally:
                del m.calls[dst]
        m.step = one_call
    else:
        m.step = step
    return live, log, hit


def tiers(mem, form, rows):
    def put_row(node, slot, j):
        key, leverage, deduction = rows[j]
        upper = rows[j+1][0] if j+1 < n else 0
        data = struct.pack("<QQQB7x", int(j+1 < n), upper, deduction, leverage)
        if node:
            mem.write(node+360+8*slot, 8, key)
            mem.put_bytes(node+32*slot, data)
        else:
            mem.put_bytes(TIERS+40*slot, struct.pack("<Q", key) + data)

    n = len(rows)
    if form == "tree":
        need(n <= 23, "at most two leaves")
        mem.put_bytes(TIERS, bytes(2048))
        mem.put_bytes(ARG+24, struct.pack("<4Q", S, TIERS if n else 0, int(n > 11), n))
        if n <= 11:
            mem.write(TIERS+450, 2, n)
            for j in range(n):
                put_row(TIERS, j, j)
        else:
            middle = n // 2
            mem.write(TIERS+450, 2, 1)
            put_row(TIERS, 0, middle)
            for side, indices in enumerate((range(middle), range(middle+1, n))):
                node = TIERS + 608 + 512*side
                mem.write(TIERS+456+8*side, 8, node)
                mem.write(node+352, 8, TIERS)
                mem.write(node+448, 2, side)
                mem.write(node+450, 2, len(indices))
                for slot, j in enumerate(indices):
                    put_row(node, slot, j)
    else:
        need(form in ("queue", "wrapped"), "tier layout")
        capacity = n+2
        head = capacity-1 if form == "wrapped" and n else 0
        mem.put_bytes(ARG+24, struct.pack("<4Q", capacity, TIERS, head, n))
        for j in range(n):
            put_row(None, (head+j) % capacity, j)


def run(m, entry, calls, form, rows, named, text, token, fail, grow):
    m.memory.reset()
    m.arena.next = driver.ARENA
    m.seen.clear()
    mem = m.memory
    live, log, hit = install(m, calls, fail, entry)
    mem.put_bytes(DESC, text or b"\x00")
    mem.put_bytes(ARG, struct.pack("<3Q", len(text), DESC, len(text)))
    tiers(mem, form, rows)
    mem.write(ARG+56, 8, token)
    original = [mem.bytes_at(p, n) for p, n in ((ARG, 64), (DESC, len(text)), (TIERS, 2048))]
    cap, buf = (0, 1) if grow else (8192, BASE+0xB000)
    mem.put_bytes(WRITER, struct.pack("<QQQBBBBI", cap, buf, 0, 0, 0, 0, named, 1024))
    m.run(entry, {X.RDI: OUT, X.RSI: ARG, X.RDX: WRITER})
    need(hit == ([fail] if fail else []), "wrong exit")
    if not fail:
        need(all(calls[k] in m.seen for k in (516, 629, 743)), "field helper bypassed")
    need(0x3D70FD0 in m.seen, "collector bypassed")
    need(original == [mem.bytes_at(p, n) for p, n in ((ARG, 64), (DESC, len(text)), (TIERS, 2048))],
         "source changed")
    capacity, buf, size = struct.unpack("<3Q", mem.bytes_at(WRITER, 24))
    need(size <= capacity and live == ({buf: capacity} if grow else {}), "live allocation set")
    result = struct.unpack("<3Q", mem.bytes_at(OUT, 24))
    return result if fail else result[:1], mem.bytes_at(buf, size), log, capacity


def cases():
    amounts = [0, 1, 126, 127, 128, 254, 255, 256, 65534, 65535, 65536,
               2**32-1, 2**32, S-1, S, MAX]
    for n, length, token in [(0, 0, 0), (1, 1, 127), (2, 2, 128), (3, 31, 255),
                             (4, 32, 256), (5, 33, 65535), (11, 255, 65536),
                             (15, 256, 2**32-1), (16, 257, MAX)]:
        rows = [(amounts[j], (1, 127, 128, 255)[j % 4], amounts[-1-j]) for j in range(n)]
        text = b"x" * length if length != 2 else "Δ".encode()
        for named in (0, 1):
            yield rows, named, text, token


def integer(n):
    if n < 128:
        return bytes([n])
    for tag, width in enumerate([1, 2, 4, 8], 0xCC):
        if n < (1 << (8*width)):
            return bytes([tag]) + n.to_bytes(width, "big")
    raise ValueError("integer too large")


def string(data):
    n = len(data)
    if n <= 31:
        return bytes([0xA0+n]) + data
    if n <= 255:
        return bytes([0xD9, n]) + data
    return b"\xda" + n.to_bytes(2, "big") + data


def expected(rows, named, text, token):
    def key(name):
        return string(name.encode()) if named else b""

    header = b"\x83" if named else b"\x93"
    description = header + key("description")
    tiers = description + string(text) + key("margin_tiers")
    seq = bytes([0x90+len(rows)]) if len(rows) < 16 else b"\xdc" + len(rows).to_bytes(2, "big")
    for row in rows:
        seq += header
        for name, value in zip(("lower_bound", "max_leverage", "maintenance_deduction"), row):
            seq += key(name) + integer(value)
    collateral = tiers + seq + key("collateral_token")
    return {
        "description": ((S, 1, 0x1234), description),
        "tiers": ((S+1, 0x5678, 0x9ABC), tiers),
        "token": ((S, 1, 0xDEF0), collateral),
        "": ((S+4,), collateral + integer(token)),
    }


def fixtures():
    lines = ["rows\tnamed\ttext\ttoken\tdescription_at\ttiers_at\ttoken_at\twire"]
    for args in cases():
        rows, named, text, token = args
        want = expected(*args)
        encoded = ",".join(":".join(map(str, row)) for row in rows)
        ends = [len(want[key][1]) for key in FAIL]
        lines.append("\t".join(map(str, (encoded, named, text.hex(), token, *ends, want[""][1].hex()))))
    return "\n".join(lines) + "\n"


def exercise(m, va, calls):
    count = 0
    for args in cases():
        want = expected(*args)
        for form in ("queue", "wrapped", "tree"):
            for grow in (False, True):
                for fail in ("", *FAIL):
                    key = (hex(va), len(args[0]), args[1], form, grow, fail)
                    node = run(m, va, calls, form, *args, fail, grow)
                    model = run(m, MODEL, calls, form, *args, fail, grow)
                    need(node == model, f"trace difference {key}")
                    need(node[:2] == want[fail], f"unexpected return or prefix {key}")
                    count += 1
    return count

def controls(m, va, calls):
    args = ("wrapped", [(0, 1, 99), (100, 255, MAX)], 1, b"test", 128)
    original = m.read_code
    # The two error blocks have different order. Each tuple gives the
    # node and compiler offsets, old and changed bytes, and selected exit.
    changes = [
        (763, 763, 0x75, 0x74, ""),                 # success skips description free
        (791, 791, 0x74, 0x75, "description"),      # inverted condition (see below)
        (879, 815, 0x75, 0x74, "tiers"),
        (912, 912, 0x75, 0x74, "token"),
        (815, 839, 0x74, 0x75, ""),                 # skip tier buffer free
        (825, 849, 0x03, 0x02, "token"),            # wrong deallocation size
        (863, 799, 0x10, 0x08, "tiers"),            # copy the wrong error word
        (493, 493, 0x74, 0x75, "description"),      # corrupt field name
    ]
    for off, model_off, old, new, failure in changes:
        good = run(m, va, calls, *args, failure, True)
        for entry, pos in [(va, off), (MODEL, model_off)]:
            before, after = old, new
            if entry == MODEL and off in (791, 879):
                before, after = new, old
            at = entry + pos
            need(original(at, 1) == bytes([before]), "control original")

            def patch(start, count):
                data = bytearray(original(start, count))
                if start <= at < start+count:
                    data[at-start] = after
                return bytes(data)

            m.cache.clear()
            m.read_code = patch
            try:
                try:
                    bad = run(m, entry, calls, *args, failure, True)
                except ValueError as exc:
                    need(str(exc) == ("sized release" if off == 825 else "live allocation set"),
                         "unexpected control exception")
                    need(off not in (863, 493), "wrong failure category")
                else:
                    need(off in (863, 493) and bad[:2] != good[:2], "undetected control")
            finally:
                m.read_code = original
                m.cache.clear()
    return len(changes) * 2


def main():
    check_manifest()
    image = X.load_image()
    need(digest(image.blob) == SHA, "wrong capture")
    need((HERE / "cases.tsv").read_bytes() == fixtures().encode(), "fixture mismatch")
    for va in STARTS:
        calls, code = inputs(image, va)
        m = machine(image, code)
        count = exercise(m, va, calls)
        neg = controls(m, va, calls)
        need((count, neg) == (432, 16), "incomplete comparison")
        print(f"{va:#x} {count} paired traces, {neg} controls rejected")


if __name__ == "__main__":
    main()
