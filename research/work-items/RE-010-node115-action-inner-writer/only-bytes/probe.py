"""Static #115 inner tuple checks. Only the independently built Rust control runs natively."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SPOT = HERE.parents[1] / "RE-005-node115-spot-deploy"
sys.path[:0] = [str(HERE.parent), str(SPOT)]
from verify_writer import (ACT, OUT, RDI, RSI, RDX, RAX, SHA, WRITER, USER, SIGNER,
                           ACTION, END, model, require, rmp, signing)
import spot

PROBE, CHILD = 0x36b1570, 0x3b5a620
NONE = 1 << 63
NAMES = ((0x79d5a6, b"Action"), (0x79d6bf, b"SpotDeploy"), (0x45a144, b"type"),
         (0x79c82d, b"spotDeploy"))
ADDRESSES = bytes(range(21, 61))
PREFIX = b"\x93" + b"".join(b"\xd9\x2a0x" + ADDRESSES[n:n+20].hex().encode() for n in (0, 20))
MODES = (None, b"\x7f\x80", b"\xff\x00")
CALLS = (0x41d48fd, 0x41d4919, 0x41d4929)
FLUSH = (0x41d49c6, 0x41d4a0d, 0x41d4a0d)


def descriptor(cpu, ptr):
    mem, regs = cpu.memory, cpu.regs
    require(regs[RDI] == ptr+8, "nested value")
    require(regs[RSI] == regs[model.RSP]+16, "descriptor location")
    for i, (address, text) in enumerate(NAMES):
        p = regs[RSI]+16*i
        require((mem.read(p, 8), mem.read(p+8, 8)) == (address, len(text)), "descriptor")
        require(mem.bytes_at(address, len(text)) == text, "literal")


def raw(image, tags, patches=None):
    cpu = model.Machine(image, patches)
    cpu.real = {CHILD}
    mem, original = cpu.memory, cpu.step
    visits = []

    def step(row):
        if row.va == CHILD:
            descriptor(cpu, ACT)
            visits.append(word)
        return original(row)

    cpu.step = step
    for word in tags:
        # No claim that these words describe well-formed native values.
        data = struct.pack("<Q", word) + b"\x55"*232
        mem.put_bytes(ACT, data)
        cpu.seen.clear()
        result = cpu.run(PROBE, {RDI: ACT})
        index = word-134 if word >= 134 else 20
        nested = ((index-28) & 0xffffffff) >= 64 and index >= 27
        require((CHILD in cpu.seen) == nested, "branch")
        require(result & 255 == 1, "reject")
        require(mem.bytes_at(ACT, 240) == data, "probe modified action")
    return visits


def cases(oracle):
    rows = signing.rows(SPOT/"actions.tsv")
    require([(int(r["selector"]), int(r["case"])) for r in rows] ==
            [(j, k) for j in range(16) for k in range(12)], "spot grid")
    for row in rows:
        j, k = int(row["selector"]), int(row["case"])
        body, objects = spot.setup(j, k)
        yield f"spot.{j}.{k}", struct.pack("<Q", 161) + body[:232], objects, bytes.fromhex(row["named"])
    seen = set()
    for row, checked in zip(rmp.inputs(), signing.rows(rmp.HERE/"cases.tsv"), strict=True):
        buf = rmp.native(row)[1]
        named = bytes.fromhex(oracle.wire(row[0], buf[8:], [], True, False))
        require(hashlib.sha256(named).hexdigest() == checked["direct_wire_sha256"], "direct writer")
        if named not in seen:
            seen.add(named)
            yield f"other.{row[0]}.{row[1]}", buf, [], named


def scalar(b):
    return bytes([b]) if b < 128 else bytes([204, b])


def writer(oracle, case, buffered, fail=None):
    label, child, objects, named = case
    vec, buf, cap = ACT+512, model.HEAP_BASE+0x200000, 4096
    record = ADDRESSES + struct.pack("<Q", rmp.CHILD)
    guard = b"\xcc"*cap
    parts = [b"\x93", *(scalar(b) for b in buffered)] if buffered else [PREFIX]
    want = b"".join(parts[:fail]) + (named if fail is None else b"")
    require(len(want) < cap and len(child) == 240, "extent")

    def run(cpu, mem):
        cpu.seen.clear()
        for ptr, obj in [*objects, (ACT, record), (rmp.CHILD, child), (OUT, guard[:32]),
                         (vec, struct.pack("<3Q", cap, buf, 0)), (buf, guard)]:
            mem.put_bytes(ptr, obj)
        events, releases, flush = [], [], []
        original = cpu.step
        scratch = oracle.rig.take(2, 1) if buffered else None

        def watch(row):
            va, regs = row.va, cpu.regs
            sp = regs[model.RSP]
            if va in CALLS:
                events.append(va)
                require(mem.read(sp, 8) == NONE and mem.read(sp+16, 8) == 0, "tuple state")
                require(mem.read(sp+24, 8) == sp+120 and mem.read(sp+32, 4) == 3, "tuple metadata")
                length = (1, 45, 89)[len(events)-1]
                require(mem.read(vec+16, 8) == length and mem.bytes_at(buf, length) == PREFIX[:length],
                        "address prefix")
                if va != CALLS[-1]:
                    require(regs[RSI] == sp and regs[RDX] == ACT+20*(len(events)-1), "address arguments")
                if va == CALLS[-1] and buffered:
                    # Counterfactual: two byte elements in place of the two addresses.
                    mem.put_bytes(scratch, buffered)
                    mem.put_bytes(sp, struct.pack("<3Q", 2, scratch, 2))
                    mem.write(vec+16, 8, 0)
                    mem.put_bytes(buf, guard)
            elif va == PROBE:
                require(regs[RDI] == rmp.CHILD, "probe argument")
            elif va == CHILD:
                descriptor(cpu, rmp.CHILD)
            elif va in FLUSH:
                k = len(flush)
                require(buffered and va == FLUSH[k] and regs[RDX] == (3, *buffered)[k], "flush")
                flush.append(va)
                if k == fail:
                    mem.put_bytes(regs[RDI], struct.pack("<2Q", 1, 0xabc))
                    regs[RAX] = regs[RDI]
                    return row.next
            elif va in (0x41d499a, 0x41d4a3f):
                require((regs[RDI], regs[RSI], regs[RDX]) == (scratch, 2, 0), "release arguments")
                require(mem.bytes_at(scratch, 2) == buffered, "released bytes")
                releases.append(va)
            elif va == 0x41d4942:
                require(mem.read(sp, 8) == NONE and regs[RSI] == rmp.CHILD, "child dispatch")
                require(bool(releases) == bool(buffered), "release before dispatch")
            return original(row)

        cpu.step = watch
        try:
            result = cpu.run(WRITER, {RDI: OUT, RSI: vec, RDX: ACT})
        finally:
            cpu.step = original
        require(result == OUT and mem.bytes_at(OUT+24, 8) == guard[:8], "result extent")
        require(tuple(events) == CALLS and all(a+0x29 in cpu.seen and a+0x32 not in cpu.seen
                                               for a in (USER, SIGNER)), "address path")
        require((PROBE in cpu.seen) == bool(buffered), "probe path")
        require((CHILD in cpu.seen) == bool(buffered and label.startswith("spot.")), "spot path")
        require(0x41d4a4e not in cpu.seen, "byte accepted")
        require(releases == ([0x41d499a if fail is not None else 0x41d4a3f] if buffered else []),
                "release order")
        require(tuple(flush) == (FLUSH[:fail+1 if fail is not None else 3] if buffered else ()), "calls")
        if fail is None:
            require(mem.read(OUT, 8) == NONE+4 and {ACTION, END} <= cpu.seen, "success")
        else:
            require(mem.bytes_at(OUT, 24) == struct.pack("<3Q", NONE, 1, 0xabc), "error result")
            require(not {ACTION, END} & cpu.seen, "continued on failure")
        require(mem.bytes_at(ACT, len(record)) == record and mem.bytes_at(rmp.CHILD, 240) == child and
                all(mem.bytes_at(ptr, len(obj)) == obj for ptr, obj in objects), "borrowed data")
        require(mem.bytes_at(vec, 24) == struct.pack("<3Q", cap, buf, len(want))
                and mem.bytes_at(buf, cap) == want + guard[len(want):], ("output", label, buffered))
        return want

    return oracle.evaluate(run)


def main():
    image = model.load_image(expected=SHA)
    print("Linux x86-64 #115", SHA, flush=True)
    for start, size in ((WRITER, 702), (USER, 357), (SIGNER, 357), (PROBE, 143), (CHILD, 3)):
        require(image.exact_fde(start) == (start, start+size), "FDE")
        off = image.offset(start)
        print(hex(start), size, hashlib.sha256(image.blob[off:off+size]).hexdigest())
    require(image.relative()[model.SLOT_FREE] == 0x635de30, "release")
    require(raw(image, range(226)) == [161], "low words")
    extra = [226, 2**64-1, 2**32+161, 2**32+162, 2**32+225, 2**32+226]
    require(raw(image, extra) == [extra[k] for k in (0, 1, 2, 5)], "high words")
    for address, byte, reason in [(PROBE+5, 135, "branch"), (PROBE+47, 4, "descriptor"),
                                  (CHILD+1, 0, "reject")]:
        try:
            raw(image, [161], {address: byte})
        except ValueError as e:
            require(str(e) == reason, ("wrong control", e))
        else:
            raise ValueError("mutation survived")
    print("226 low and 6 out-of-domain words, 3 mutations rejected", flush=True)
    oracle = signing.Oracle(image)
    all_cases = list(cases(oracle))
    print(len(all_cases), "distinct cases", flush=True)
    for case in all_cases[:1] + all_cases[-1:]:
        for k in range(3):
            result = writer(oracle, case, MODES[1], k)
            print("failure", case[0], k, result.hex() or "empty", flush=True)
    require(len(all_cases) == len({case[3] for case in all_cases}) == 210, "fixture count")
    control_bin = signing.ROOT/"work/action-wire-115/only-bytes/control"
    inputs = "".join(row[3].hex()+"\n" for row in all_cases)
    control = subprocess.check_output([control_bin], input=inputs, text=True).splitlines()
    require(len(control) == len(all_cases)*len(MODES), "Rust control count")
    lines = []
    for case in all_cases:
        for mode, buffered in enumerate(MODES):
            data = writer(oracle, case, buffered)
            require(control[len(lines)] == data.hex(), ("Rust disagreement", case[0], mode))
            lines.append(f"{case[0]}\t{mode}\t{len(data)}\t{hashlib.sha256(data).hexdigest()}\n")
        if len(lines) % 144 == 0:
            print(len(lines), "tuples", flush=True)
    text = "case\tmode\tlength\tsha256\n" + "".join(lines)
    path = HERE/"tuples.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_text(text)
    require(path.read_text() == text, path.name)
    print(len(lines), "tuples", hashlib.sha256(text.encode()).hexdigest())


if __name__ == "__main__":
    main()
