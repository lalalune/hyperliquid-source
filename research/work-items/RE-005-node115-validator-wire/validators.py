"""Validator, bridge, vault and externally tagged L1 signing records."""
import hashlib
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-005-node115-action-signing"))
import verify as signing

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require = signing.require
P = signing.model.HEAP_BASE + 0x100000
NIL = 1 << 63
ARMS = {9: 0x240c570, 13: 0x27690d0, 16: 0x2d3fe50, 28: 0x2bdcb70,
        30: 0x29ad1e0, 41: 0x2919bf0, 45: 0x290c4b0, 46: 0x29ad9e0,
        60: 0x2a82a30, 67: 0x2917490, 79: 0x28fbc00, 83: 0x291b860,
        86: 0x28ff0c0, 87: 0x29abef0, 88: 0x269fa30}
VALUES = (0, 1, 127, 128, 255, 256, 65535, 65536, 2**32-1, 2**32, 2**63, 2**64-1)
COUNTS = (0, 1, 2, 3, 4, 10, 11, 1, 2, 1, 3, 1)


def scalar(n):
    return VALUES[n % len(VALUES)]


def block(start, size):
    return bytes((start+i) % 256 for i in range(size))


def signature(n):
    r, s = (scalar(n).to_bytes(32, "little"), scalar(n+1).to_bytes(32, "little"))
    if n & 1:
        r, s = block(n+1, 32), block(n+99, 32)
    return r+s+bytes([(0, 1, 27, 28, 127, 128, 255)[n % 7]])


def setup(index, case):
    b, aux = bytearray(512), []
    n = COUNTS[case]
    text = f"tagπ{case}".encode() if case else b""
    if index == 9:
        struct.pack_into("<6Q", b, 0, n, P, 0, n, scalar(case), scalar(case+1))
        aux.append((P, b"".join(block(i+case, 32)+signature(i+case)+bytes(7) for i in range(n))))
    elif index == 13:
        for j in range(2):
            count = COUNTS[(case+j) % 12]
            addr = P+0x1000*j
            leaf = bytearray(256)
            struct.pack_into("<3Q", b, 24*j, addr if count else 0, 0, count)
            struct.pack_into("<H", leaf, 0x36 if j else 0xe6, count)
            for k in range(count):
                if j:
                    assets = (0, 1, 127, 128, 255, 256, 65535, 65536, 2**31, 2**32-2, 2**32-1)
                    struct.pack_into("<I", leaf, 8+4*k, assets[k])
                else:
                    leaf[8+20*k:28+20*k] = block(k+case, 20)
            aux.append((addr, leaf))
    elif index == 16:
        b[:64] = block(case*19, 64)
        b[64:96] = block(case, 32)
        b[96:161] = signature(case)
        struct.pack_into("<Q20s", b, 168, scalar(case), block(case+100, 20))
    elif index == 28:
        b[0] = case & 1
    elif index in (30, 46):
        struct.pack_into("<4Q", b, 0, P if n else 0, 0, n, scalar(case+1))
        leaf = bytearray(544)
        struct.pack_into("<H", leaf, 0x21a, n)
        for k in range(n):
            struct.pack_into("<Q20s20s", leaf, 48*k, scalar(12-n+k),
                             block(case+k, 20), block(case+k+100, 20))
        aux.append((P, leaf))
        if index == 30:
            b[32:97] = signature(case)
    elif index == 41:
        struct.pack_into("<2Q", b, 0, scalar(case), scalar(case+1))
        b[16:81] = signature(case)
        b[88:128] = block(case, 40)
    elif index in (45, 83):
        struct.pack_into("<4Q32sB7x20s", b, 0, *(scalar(case+j) for j in range(4)),
                         block(case, 32), case % 6, block(case+40, 20))
    elif index == 60:
        b[0] = min(case, 2)
        b[1:21] = block(case, 20)
        struct.pack_into("<3I", b, 24, (2024 << 13) | (60 << 4) | 3,
                         45678, (0, 123000000, 123456000, 123456789)[case % 4])
    elif index == 67:
        struct.pack_into("<3Q", b, 0, case % 3, scalar(case+1), scalar(case))
    elif index == 79:
        if case % 4 == 3:
            struct.pack_into("<5Q", b, 0, len(text), P, len(text), scalar(case+1), scalar(case))
        else:
            struct.pack_into("<5Q", b, 0, NIL+case%4, len(text), P, len(text), scalar(case))
        aux.append((P, text))
    elif index in (86, 87):
        struct.pack_into("<32sQ", b, 0, block(case, 32), scalar(case))
        b[40:105] = signature(case)
    elif index == 88:
        struct.pack_into("<3Q", b, 0, NIL if case & 1 else len(text), P, len(text))
        aux.append((P, text))
    return b, aux


def decimal_ops(o, model):
    """Only the two observed instruction pairs in the u64 and u32 formatters."""
    machine = o.rig.m
    previous = machine.step
    pairs = {
        0x1689495: ("66420fc4045f01", "66420f7e4415e0", 7, 10, 32),
        0x1688a88: ("66420fc4045801", "660f7e4415ea", 0, 2, 22),
    }
    for pc, (load, store, base, index, disp) in pairs.items():
        for code, op, operand in [(load, "pinsrw", base), (store, "movd_mem", (index, disp))]:
            raw = bytes.fromhex(code)
            require(machine.read_code(pc, len(raw)) == raw, "decimal formatter opcode")
            machine.cache[pc] = model.Insn(pc, len(raw), op, a=operand)
            pc += len(raw)

    def step(row):
        if row.op == "pinsrw":
            value = machine.memory.read(machine.regs[row.a] + 2 * machine.regs[11], 2)
            machine.xmm[0] = (machine.xmm[0] & ~0xffff0000) | (value << 16)
        elif row.op == "movd_mem":
            index, disp = row.a
            addr = (machine.regs[5] + machine.regs[index] - disp) & (2**64-1)
            machine.memory.write(addr, 4, machine.xmm[0] & 0xffffffff)
        else:
            return previous(row)
        return row.next

    machine.step = step


def probe(image):
    o = signing.Oracle(image)
    decimal_ops(o, signing.model)
    for pc, first, n in [(0x5fd578, 0x291fe30, 6), (0x5fd23c, 0x28fbc00, 4)]:
        _, last = image.exact_fde(first)
        table = struct.unpack_from(f"<{n+1}i", image.blob, image.offset(pc))
        require(all(first <= pc+x < last for x in table[:n]), "selector target")
        require(not first <= pc+table[n] < last, "adjacent table")
    arms = [r for r in signing.rows(HERE.parent/"RE-010-action-serialize-tag-dispatch-115/arms.tsv")
            if int(r["fde_start"], 16) == signing.DISPATCH]
    records, callees = [], []
    for index, start in ARMS.items():
        arm = arms[index]
        require(int(arm["index"]) == index and int(arm["serializer_call"], 16) == start, "arm")
        end = image.exact_fde(start)[1]
        callees.append((index, arm["wire_name"], arm["arm"], hex(start), hex(end)))
        for case in range(2 if index == 28 else 12):
            buf, objects = setup(index, case)
            compact = o.wire(index, buf, objects, False, False)
            named = o.wire(index, buf, objects, True, False)
            for mode, expected in ((False, compact), (True, named)):
                require(o.wire(index, buf, objects, mode, True) == expected, ("data", index, case))
            digests = []
            for multi in (False, True):
                status, calls = o.dispatch(index, buf, objects, 3, multi, 0)
                require(status == 0x1a2 and len(calls) == 1, ("guard", index, case, multi))
                prefix = b""
                if multi:
                    prefix = b"\x93" + b"".join(b"\xd9\x2a0x"+bytes(range(b, b+20)).hex().encode()
                                                for b in (21, 41))
                preimage = prefix + bytes.fromhex(named) + struct.pack(">QB", signing.NONCE, 0)
                require(o.rig.updates[0] == preimage, ("preimage", index, case, multi))
                digests.append(calls[0])
            records.append((index, case, compact, named, *digests))
        print(index, arm["wire_name"], len(records), flush=True)
    for pc in (0x1689495, 0x168949c, 0x1688a88, 0x1688a8f):
        require(pc in o.rig.m.seen, f"formatter instruction {pc:#x}")
    return {"arms.tsv": ("index name arm start end", callees),
            "validators.tsv": ("index case compact named direct payload", records)}


def main():
    print(HERE.name, TARGET, flush=True)
    output = probe(signing.model.load_image(expected=TARGET))
    for filename, (names, rows) in output.items():
        raw = signing.table(names, rows)
        file = HERE / filename
        if sys.argv[1:] == ["--write"]:
            file.write_text(raw)
        require(file.read_text() == raw, filename)
        print(filename, len(rows), hashlib.sha256(raw.encode()).hexdigest())


if __name__ == "__main__":
    main()
