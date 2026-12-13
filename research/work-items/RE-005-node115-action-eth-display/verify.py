"""Probe the #115 L1 Ethereum error nested under action error 352."""
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-005-node115-action-error-arguments")))
import probes as p

m = p.model
require = p.require
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MAX = (1 << 64)-1
DATA = p.D, len(p.DATA)
TABLES = [(0x940e64, 37, 0x5bd7df0), (0x940ef8, 5, 0x5bd7df0),
          (0x940f0c, 14, 0x5bd8670), (0x940f44, 38, 0x5bd8880),
          (0x9418c0, 20, 0x5bdb0c0)]


def setup(image):
    oracle = p.Oracle(image)
    cpu = oracle.rig.m
    require(image.relative()[0x64dfa60] == 0x6500098, "feature cache")
    cpu.memory.statics[0x6500098] = 1
    # Empty writes may have a dangling non-null pointer. No bytes are read.
    read = cpu.memory.bytes_at
    cpu.memory.bytes_at = lambda address, n: read(address, n) if n else b""
    # Only add the observed lane-one insertions needed by the decimal writers.
    pins = {
        0x5bdb605: ("66420fc4045f01", m.RDI, m.R11, 0),
        0x14508e5: ("66420fc4045f01", m.RDI, m.R11, 0),
        0x167d5d3: ("660fc4045301", m.RBX, m.RDX, 0),
        0x167d620: ("660fc4044b01", m.RBX, m.RCX, 0),
        0x167d65c: ("660fc4044b01", m.RBX, m.RCX, 0),
        0x167d72a: ("660fc4044301", m.RBX, m.RAX, 0),
        0x167d762: ("660fc40c4301", m.RBX, m.RAX, 1),
        0x167d7b5: ("660fc4144301", m.RBX, m.RAX, 2),
        0x167d7e7: ("660fc41c4301", m.RBX, m.RAX, 3),
        0x167d864: ("66430fc4045101", m.R9, m.R10, 0),
    }
    for va, (raw, _, _, _) in pins.items():
        size = len(raw)//2
        require(cpu.read_code(va, size).hex() == raw, "digit pair")
        cpu.cache[va] = m.Insn(va, size, "digits")
    require(cpu.read_code(0x1686a29, 6).hex() == "41f6f70fb6d4", "div r15b and movzx edx,ah")
    require(cpu.read_code(0x5bd976d, 9).hex() == "0fc6d0e4660f71f207", "ABI length test")
    cpu.cache[0x5bd976d] = m.Insn(0x5bd976d, 9, "shuffle_and_shift")
    require(m.glob_dat_names(image)[0x64df9f8] == "bcmp", "bytes equality")
    def bcmp(c):
        n = c.regs[m.RDX]
        a = c.memory.bytes_at(c.regs[m.RDI], n)
        b = c.memory.bytes_at(c.regs[m.RSI], n)
        c.regs[m.RAX] = int(a != b)

    oracle.rig.slot_hooks[cpu.memory.statics[0x64df9f8]] = bcmp
    oracle.rig.set_mode(True)
    step = cpu.step

    def local(row):
        if row.op == "digits":
            _, base, idx, dest = pins[row.va]
            pair = cpu.memory.read(cpu.regs[base]+2*cpu.regs[idx], 2)
            cpu.xmm[dest] = (cpu.xmm[dest] & ~0xffff0000) | (pair << 16)
        elif row.op == "shuffle_and_shift":
            # shufps xmm2,xmm0,0xe4 then psllw xmm2,7.
            lanes = (cpu.xmm[2] & MAX) | (cpu.xmm[0] & (MAX << 64))
            cpu.xmm[2] = (lanes << 7) & int("ff80"*8, 16)
        elif row.va == 0x1686a29:
            q, r = divmod(cpu.regs[m.RAX] & 0xffff, cpu.regs[m.R15] & 255)
            require(q < 256, "byte divide")
            cpu.regs[m.RAX] = (cpu.regs[m.RAX] & ~0xffff) | (r << 8) | q
        elif row.va == 0x1686a2c:
            cpu.regs[m.RDX] = (cpu.regs[m.RAX] >> 8) & 255
        else:
            return step(row)
        return row.next

    cpu.step = local
    return oracle


def sample(arm, *fields):
    record = bytearray(112)
    struct.pack_into("<H", record, 0, 352)
    record[16] = arm
    for off, data in fields:
        if isinstance(data, tuple):
            data = struct.pack("<"+"Q"*len(data), *data)
        require(off+len(data) <= 96, "record extent")
        record[16+off:16+off+len(data)] = data
    return bytes(record)


def external(offset):
    # Deliberately constructed object. +0x20 holds #115 u64 Display.
    return [(offset, (p.P+104, p.P+64)), (80, (0x1689420,)), (88, (42,))]


def cases():
    for arm in range(37):
        if arm in (3, 5, 10, 15, 16, 17, 18, 21, 26, 27, 29, 30, 31, 32, 34, 36):
            continue
        yield sample(arm)
    yield sample(36, *external(8))
    for arm in (21, 27, 29, 30):
        yield sample(arm, (8, (8, *DATA)))
    for variant in (0, 1):
        yield sample(31, (8, (variant, 8, *DATA)))
    for arm in (26, 32):
        for seconds, ns in [(0, 0), (0, 123), (0, 123456), (0, 1000000),
                            (1, 0), (2, 1000000), (51, 120000000)]:
            yield sample(arm, (1, bytes(range(32))), (8 if arm == 26 else 40, (seconds, ns)))
    for n in (0, 1, 2, 10, MAX):
        yield sample(10, (8, (n, MAX-n)))
        yield sample(34, (8, (MAX-n, n)), (56, DATA))
    for b in (bytes(20), bytes(range(20)), bytes([255])*20):
        yield sample(17, (1, b))
    for k in range(5):
        yield sample(18, (1, bytes([k])))
    for k in range(11):
        args = DATA if k == 9 else (123, 456)
        yield sample(16, (8, (k, *args)))
    for k in range(6):
        yield sample(5, (8, (1, k, 234)), (48, (1, 5, MAX)))
    for k in range(3):
        yield sample(5, (8, bytes([0, k])+bytes(range(32))), (48, (1, 2)))

    for arm in (3, 15):
        for k in range(52 if arm == 3 else 38):
            if k == 49:
                continue  # The sub-38 niche shares the transaction table.
            if k in (37, 51):
                yield sample(arm, (16, (k,)), *external(24))
            elif k == 22:
                for flag in (0, 1):
                    yield sample(arm, (16, (k, flag, *DATA)))
            elif k == 23:
                for reason in range(20):
                    if reason == 10:
                        yield sample(arm, (16, (k, 8, *DATA)))
                    else:
                        for sub in range(6 if reason == 0 else 1):
                            yield sample(arm, (16, (k, (1 << 63)+reason, sub)))
            else:
                yield sample(arm, (16, (k, 123, 456, 7, 8, 9, 10, 11, 12)))
    for limbs in [(0,)*8, (MAX,)*8, (10, 0, 0, 0, 20, 0, 0, 0)]:
        yield sample(15, (16, (5, *limbs)))
    for arm, k in [(15, 36), (3, 45)]:
        yield sample(arm, (16, (k, 0, MAX, MAX, MAX, MAX)))
    for k in [0, 6, 17, 18, 20, 21, 32]:
        yield sample(15, (16, (k, MAX, 0)))


def revert_data():
    def word(n):
        return n.to_bytes(32, "big")

    yield from (b"", b"hello", b"\xff\xfe", bytes(35), bytes(36), b"a"*36, b"\xff"*36,
                bytes.fromhex("1234abcd")+word(32)+word(5)+b"Hello")
    panic = bytes.fromhex("4e487b71")
    for n in (0, 1, 17, 18, 33, 34, 49, 50, 65, 81, 255, 256, 100000, (1 << 64)+1):
        yield panic + word(n)
    yield panic + word(1) + b"extra"
    for off, n, data in [
            (32, 0, b""), (32, 2, b"yp"), (32, 6, b"hello"),
            (32, 5, b"hello"+bytes(27)), (32, 6, b"hello"+bytes(27)),
            (32, 3, b"a\xffb"+bytes(29)), (1, 3, b"foo"), (0, 4, b"last"),
            (64, 4, b"nice"), (1 << 64, 1, b"f"), (32, 1 << 64, b"f"),
            (32, 1, b"a"*36), (32, 1000, b"")]:
        yield bytes.fromhex("08c379a0") + word(off) + word(n) + data


def main():
    im = m.load_image(expected=TARGET)
    oracle = setup(im)
    print(HERE.name, TARGET)
    for slot, va in [(0x64ec258, 0x5bd8880), (0x64ec260, 0x5bd8670), (0x64ec268, 0x5bd84e0)]:
        require(im.relative()[slot] == va, "table edge")
    tables = ["table\tindex\tdestination\tstart\tend"]
    for base, size, va in TABLES:
        start, end = im.exact_fde(va)
        for j in range(size):
            dest = base + struct.unpack_from("<i", im.blob, im.offset(base)+4*j)[0]
            require(start <= dest < end, "table entry")
            tables.append(f"{base:#x}\t{j}\t{dest:#x}\t{start:#x}\t{end:#x}")
    lines = ["record\toutput"]
    arms = set()
    for record in cases():
        arms.add(record[16])
        try:
            text = oracle.render(record)
        except Exception as exc:
            raise ValueError(f"case {len(lines)} {record.hex()}") from exc
        require(text.startswith("L1 eth api error: "), "writer prefix")
        lines.append(record.hex()+"\t"+text.encode().hex())
    require(arms == set(range(37)), "selector domain")
    reverts = ["record\tdata\toutput"]
    original = p.DATA
    try:
        for data in revert_data():
            p.DATA = data
            row = sample(15, (16, (22, 1, p.D, len(data))))
            output = oracle.render(row)
            reverts.append("\t".join([row.hex(), data.hex(), output.encode().hex()]))
    finally:
        p.DATA = original
    for name, rows in [("tables.tsv", tables), ("cases.tsv", lines), ("reverts.tsv", reverts)]:
        content = "\n".join(rows)+"\n"
        if sys.argv[1:] == ["--write"]:
            (HERE/name).write_text(content)
        require((HERE/name).read_text() == content, name)
        print(name, len(rows)-1)
    print("37 Ethereum selectors, 38 transaction arms, 20 EVM halt reasons")


if __name__ == "__main__":
    main()
