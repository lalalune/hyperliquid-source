"""Check AgentSendAsset in the central, timed and recording layouts."""
import argparse
import hashlib
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))

import x86_115 as x
from byte_progress import require

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PATHS = {
    "central": (0x2c33240, 0x2c36330, 0x2c343b0, 0x3ca0),
    "timed": (0x5576c90, 0x557cfa0, 0x557ac40, 0x3ca0),
    "recording": (0x5576840, 0x557d3e0, 0x55788e0, 0x4810),
}
STATE = x.HEAP_BASE
OUT, USER, ACTION, ROWS, CTRL, TABLE = (STATE + n for n in
    (0x5000, 0x5100, 0x5200, 0x5400, 0x5700, 0x5800))
COPY, RELEASE = x.MARK_BASE + 1, x.MARK_BASE + 2
HASH, WRITE, FIND = 0x4717440, 0x45927a0, 0x3ed25b0
NONCE = 0x123456789abcdef0


def key(n):
    if n == 0x12:
        return bytes([0x11]) * 19 + b"\x12"
    if n == 0xac:
        return b"\xac" + bytes([0xab]) * 19
    return bytes([n]) * 20


def words(*values):
    return struct.pack("<" + "Q" * len(values), *values)


def machine(image, role, patches=None):
    entry, parse, submit, offset = PATHS[role]
    m = x.Machine(image, patches)
    m.real = {HASH, WRITE, FIND}
    m.memory.statics[0x64df508] = COPY
    mem = m.memory

    def copy(cpu):
        dst, src, size = [cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX)]
        require(size == 184, "request width")
        mem.copy(dst, src, size)
        cpu.regs[x.RAX] = dst

    def parse_request(cpu):
        output, state, texts, extra = [cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX, x.RCX)]
        require(state == STATE and mem.read(extra, 8) == 0, "parse state")
        require(mem.bytes_at(texts, 48) == words(*(ACTION + 24 * i for i in range(6))), "six texts")
        cpu.calls_seen.append("parse")
        if cpu.error:
            mem.write(output, 4, 1)
            mem.put_bytes(output + 16, cpu.error)
        else:
            mem.write(output, 4, 0)
            mem.put_bytes(output + 8, cpu.order)
        cpu.regs[x.RAX] = output

    def release(cpu):
        storage, a, b = [cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX)]
        require((a, b) == (55, 91) and mem.bytes_at(storage, 64) == cpu.order[72:136], "release")
        cpu.calls_seen.append("release")

    def forward(cpu):
        output, state, user, order, tag, nonce = [
            cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX, x.RCX, x.R8, x.R9)]
        require((output, state, tag, nonce) == (OUT, STATE, 1, NONCE), "nonce")
        require(mem.bytes_at(user, 20) == key(0x11), "original user")
        require(mem.bytes_at(order, 184) == cpu.order, "original request")
        cpu.calls_seen.append("submit")
        mem.write(output, 2, cpu.reply)
        cpu.regs[x.RAX] = output

    m.calls = {parse: parse_request, submit: forward}
    m.slots = {COPY: copy, RELEASE: release}
    return m


def trial(m, role, rows, sub, dest, guard, error=0, reply=0x1a2):
    entry, _, _, offset = PATHS[role]
    mem = m.memory
    mem.reset(0x5900)
    mem.put_bytes(STATE, bytes(0x5900))
    mem.put_bytes(USER, key(0x11))
    mem.write(ACTION + 0x90, 8, NONCE)
    mem.write(TABLE + 32, 8, RELEASE)
    n = len(rows)
    tags = bytearray([255] * 16)
    for i, (who, owner) in enumerate(rows):
        row = ROWS + 48 * i
        mem.put_bytes(row + 8, key(who) + key(owner))
        h = m.run(HASH, {x.RDI: 0, x.RSI: 0, x.RDX: row + 8})
        mem.write(row, 8, h)
        slot = h & 15
        while tags[slot] != 255:
            slot = (slot + 1) & 15
        tags[slot] = h >> 57
        mem.write(CTRL - 8 * (slot + 1), 8, i)
    mem.put_bytes(CTRL, tags * 2)
    mem.put_bytes(STATE + offset, words(n, ROWS, n, CTRL, 15, 14 - n, n, 0, 0))
    order = bytearray(range(184))
    order[:48] = words(0, 0, 1, 1, 1, 123)
    order[48:72] = words(TABLE if guard else 0, 55, 91)
    order[136:156] = key(dest)
    order[156] = int(bool(sub))
    order[157:177] = key(sub)
    m.order = bytes(order)
    m.error = struct.pack("<H", error) + bytes(range(2, 112)) if error else None
    m.reply = reply
    m.calls_seen = []
    m.seen.clear()
    m.run(entry, {x.RDI: OUT, x.RSI: STATE, x.RDX: USER, x.RCX: ACTION})
    if error:
        require(mem.bytes_at(OUT, 112) == m.error, "parser error")
    return mem.read(OUT, 2), m.calls_seen


def vectors():
    maps = (
        [], [(0xab, 0x11)], [(0x11, 0xab)], [(0xcc, 0xab)], [(0x11, 0x11)],
        [(0x12, 0x11)], [(0xac, 0x11)],
        [(0xab, 0x22), (0x11, 0x22)], [(0x11, 0x22), (0xab, 0x22)],
        [(0xab, 0x22), (0x22, 0x11)], [(0x11, 0x22), (0x22, 0xab)],
        [(0xcc, 0x11), (0xab, 0x11), (0x11, 0x22)],
        [(0x12, 0x11), (0xac, 0x11), (0xab, 0x12)],
        [(0x11, 0xab), (0xab, 0x11), (0x22, 0x11), (0x12, 0x22)],
    )
    for rows in maps:
        for sub in (0, 0xcc, 0x12, 0xab):
            for dest in (0xab, 0xac, 0x11, 0x12):
                yield rows, sub, dest


def replay(image, role):
    m = machine(image, role)
    start = PATHS[role][0]
    rows_out = ["rows\tsub\tdestination\tresult"]
    forwarded = 0
    for rows, sub, dest in vectors():
        for guard in (False, True):
            for reply in (0x1a2, 0x156):
                tag, calls = trial(m, role, rows, sub, dest, guard, reply=reply)
                require((FIND in m.seen) == (len(rows) > 1), "index path")
                require((HASH in m.seen) == (len(rows) > 1), "hash path")
                if tag == 0x199:
                    require(calls == (["parse", "release"] if guard else ["parse"]), "cleanup")
                else:
                    require(tag == reply and calls == ["parse", "submit"], "submit result")
                    forwarded += 1
                if not guard and reply == 0x1a2:
                    expected = tag
                require((tag == 0x199) == (expected == 0x199), "decision depends on guard or reply")
        spec = ",".join((key(k) + key(v)).hex() for k, v in rows) or "-"
        source = key(sub).hex() if sub else "-"
        rows_out.append(f"{spec}\t{source}\t{key(dest).hex()}\t{expected}")
    for code in (0xbb, 0x156, 0x199):
        result = trial(m, role, [(0xab, 0x22), (0x11, 0x22)], 0, 0xab, True, error=code)
        require(result == (code, ["parse"]) and FIND not in m.seen, "parser precedence")
    count = len(rows_out) - 1
    print(f"{role} {count} owner combinations x 4, {forwarded} submissions, "
          f"{4*count-forwarded} rejections, 3 parser failures")
    for offset, old, new, sub, dest, outcome in (
        (0x16d, 0x44, 0x45, 0xab, 0xab, 0x1a2),
        (0x37a, 0x74, 0x75, 0, 0x11, 0x1a2),
        (0x38c, 0x74, 0x75, 0, 0xab, 0x199),
    ):
        require(image.blob[image.offset(start + offset)] == old, "control site")
        mutant = machine(image, role, {start + offset: new})
        baseline = trial(m, role, [], sub, dest, True)
        changed = trial(mutant, role, [], sub, dest, True)
        require(baseline[0] == outcome and changed != baseline, "control missed")
        print(f"  mutate {start+offset:#x} {baseline} -> {changed}")
    return ("\n".join(rows_out) + "\n").encode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = x.load_image(expected=SHA)
    print(f"node #115 sha256 {SHA}")
    for va in (HASH, WRITE, FIND):
        _, end = image.exact_fde(va)
        source = image.blob[image.offset(va):image.offset(end)]
        print(f"helper {va:#x}..{end:#x} {hashlib.sha256(source).hexdigest()}")
    results = [replay(image, role) for role in PATHS]
    require(len(set(results)) == 1, "router disagreement")
    path = HERE / "owners.tsv"
    if args.write:
        path.write_bytes(results[0])
    require(path.read_bytes() == results[0], "recorded fixtures")
    print("owners.tsv sha256", hashlib.sha256(results[0]).hexdigest())


if __name__ == "__main__":
    main()
