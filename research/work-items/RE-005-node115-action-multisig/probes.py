"""Exercise the two #115 MultiSig prechecks with synthetic single-leaf state."""
from functools import cache
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-005-node115-action-signing")))
import verify as v

m = v.model
require = v.require
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
STATE = m.HEAP_BASE + 0x100000
GROUP, LEAF = STATE + 0x6000, STATE + 0x6400
SIGS, L1, KNOWN = STATE + 0x7000, STATE + 0x7400, STATE + 0x7500
ACT, INNER = m.ACT, m.ACT + 256
USER = bytes([33])*20
COPIES = [(0x4d90ee0, 0xb9a, 0x4018, 0x978, 0x3b80),
          (0x4d915c0, 0x170a, 0x4b88, 0x14e8, 0x46f0)]


@cache
def addr(key):
    return m.keccak256(bytes([key])*64)[12:]


def probe(oracle, copy, idx, keys, threshold, flags, delta):
    entry, chain, groups, users, aliases = copy
    typed = idx == 40
    if typed:
        _, cid, fields = v.layouts()["UsdSend", False]
        body, strings = v.record(cid, fields, 3)
    else:
        body, strings = bytes(512), []

    def run(cpu, mem):
        seen = []

        def compare(c):
            n = c.regs[m.RDX]
            require(n == 20, "address width")
            a = mem.bytes_at(c.regs[m.RDI], n)
            b = mem.bytes_at(c.regs[m.RSI], n)
            c.regs[m.RAX] = ((a > b) - (a < b)) & m.MASK[8]

        def recovery(c):
            i = len(seen)
            require(c.regs[m.RSI] == SIGS+72*i and i < len(keys), "signature stride")
            seen.append(mem.bytes_at(c.regs[m.RDX], 32).hex())
            key = keys[i]
            mem.put_bytes(c.regs[m.RDI], bytes([int(key == 0)]) + addr(key))

        mem.put_bytes(STATE, bytes(0x8000))
        mem.write(STATE+chain, 1, 3 ^ bool(flags & 128))
        mem.put_bytes(STATE+groups, struct.pack("<3Q", 1 << 63, GROUP, 0))
        mem.put_bytes(GROUP+0x168, USER)
        mem.write(GROUP+0x246, 2, int(not flags & 1))
        allowed = sorted(addr(i) for i in range(1, 11))
        mem.put_bytes(GROUP, struct.pack("<4Q", LEAF, 0, len(allowed), threshold))
        mem.put_bytes(LEAF+8, b"".join(allowed))
        mem.write(LEAF+0xe6, 2, len(allowed))
        outer = addr(11 if flags & 8 else 1)
        mem.put_bytes(STATE+users-8, struct.pack("<QQ", L1, 1))
        mem.put_bytes(L1+0x48, addr(12) if flags & 2 else outer)
        mem.put_bytes(STATE+aliases+8, struct.pack("<QQ", KNOWN, int(not flags & 4)))
        mem.put_bytes(KNOWN+8, outer + (addr(11) if flags & 16 else addr(1)))
        mem.put_bytes(ACT, struct.pack("<4Q", len(keys), SIGS, len(keys), INNER)
                      + USER + outer + v.CHAIN_ID)
        signer = bytearray(outer)
        if delta >= 0:
            signer[delta] ^= 1
        mem.put_bytes(ACT+128, signer)
        mem.put_bytes(ACT+160, bytes([int(bool(flags & 32))])+bytes([3])*20)
        mem.put_bytes(INNER, struct.pack("<Q", 0 if idx == 20 else 0x86+idx)+body)
        for ptr, value in strings:
            mem.put_bytes(ptr, value)
        for i, key in enumerate(keys):
            mem.put_bytes(SIGS+i*72, bytes([key])+bytes(31)+b"\x34\x12"+bytes(30)+bytes([27])+bytes(7))
        cpu.slots[mem.statics[0x64dfb50]] = compare
        cpu.slots[0x1536a90] = recovery
        args = {m.RDI: m.OUT, m.RSI: ACT, m.RDX: STATE, m.RCX: ACT+160,
                m.R8: v.NONCE + bool(flags & 256), m.R9: int(bool(flags & 64))}
        cpu.run(entry, args, (123, ACT+128))
        status = mem.read(m.OUT, 2)
        if status == 0x1a2:
            require(mem.bytes_at(m.OUT+2, 20) == USER, "returned account")
        if status == 0x158:
            require(mem.read(m.OUT+8, 8) == ACT, "oversize error payload")
        require(len(set(seen)) <= 1, "payload digests differ")
        return hex(status), len(seen), seen[0] if seen else "-"

    return oracle.evaluate(run)


def cases():
    # A threshold of one and no signatures stops after the outer gates.
    for i in range(92):
        yield i, (), 1, 0, -1
    for i in (0, 40):
        for keys, limit in [
                ((), 0), ((), 1), ((1,), 1), ((2,), 2), ((1, 2), 2), ((2, 2), 2),
                ((3, 2, 3, 1), 3), ((2, 1, 11), 1), ((1, 0), 1), ((0, 11), 2),
                ((11, 0), 1), ((1,)*10, 2), ((0,)*11, 1), (tuple(range(10, 0, -1)), 10),
                ((1, 2), (1 << 64)-1)]:
            yield i, keys, limit, 0, -1
        for flags in (1, 2, 3, 4, 8, 16, 24, 31, 32, 64, 96, 128, 256, 288, 320, 480):
            yield i, (1, 2), 2, flags, -1
        for delta in range(20):
            yield i, (1,), 1, 3, delta
    for i in (20, 25, 52, 56):
        yield i, (), 0, 3, 19
    for flags in (1, 2, 4, 16, 32):
        yield 0, (0,)*11, 1, flags, -1


def main():
    image = m.load_image(expected=TARGET)
    print(HERE.name, TARGET)
    require(m.glob_dat_names(image)[0x64dfb50] == "memcmp", "comparison binding")
    for slot, target in [(0x64e7860, 0x36c2030), (0x64e8120, 0x36c3180),
                         (0x64e0ad8, 0x1536a90)]:
        require(image.relative()[slot] == target, "callee binding")
    for start in (0x4d90ee0, 0x4d915c0, 0x36c2030, 0x4d907c0, 0x4d909b0,
                  0x55fedb0, 0x55feb90, 0x4716b00, 0x51d19b0, 0x51d3200, 0x36c3180):
        print("FDE", *(hex(x) for x in image.exact_fde(start)))
    oracle = v.Oracle(image)
    lines = ["index\tkeys\tthreshold\tflags\tflip\tstatus\tcalls\tdigest"]
    for args in cases():
        a, b = [probe(oracle, copy, *args) for copy in COPIES]
        require(a == b, f"copies differ for {args}")
        idx, keys, limit, flags, delta = args
        lines.append("\t".join(map(str, (idx, bytes(keys).hex(), limit, flags, delta, *a))))
    path = HERE / "cases.tsv"
    content = "\n".join(lines)+"\n"
    if sys.argv[1:] == ["--write"]:
        path.write_text(content)
    require(path.read_text() == content, "saved cases")
    print(len(lines)-1, "cases per caller", 2*(len(lines)-1), "comparisons")
    print("set insertion callees", *(hex(va) for va in (0x51d3200, 0x4c39500)
                                      if va in oracle.rig.real_extra))


if __name__ == "__main__":
    main()
