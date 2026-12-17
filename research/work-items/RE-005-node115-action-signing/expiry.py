"""Check the #115 preflight path after lookup eligibility, up to normal dispatch or error."""
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import action_wire_nonce_admission_115 as m

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WEIGHT = 0x36c5a80
LIMIT = 2**64 - 1
SP, INPUT, KEY, COST = m.STACK_TOP - 0x1000, m.CTX + 0x6000, bytes(range(20)), m.CTX + 0x7000


def require(test, message):
    if not test:
        raise ValueError(message)


def action(mem, idx, count, second, hip, niche):
    p = INPUT + 16
    mem.put_bytes(p, bytes(0x130))
    mem.write(p, 8, 0x86 + idx)
    mem.write(p+24, 8, count)
    if idx == 24:
        mem.write(p+32, 8, count)
        mem.write(p+64, 8, second)
    elif idx == 52:
        mem.write(p+32, 8, p+128)
        mem.write(p+128, 8, 0x94)
        mem.write(p+152, 8, second)
    elif idx == 68:
        mem.write(p+8, 1, hip)
        mem.write(p+16, 8, (1 << 63) + niche if niche != 5 else 0)
        for i in range(3):
            mem.write(p+32+i*8, 8, count+i)
    return p


def weight_cases(machine):
    yield "index\tcount\tsecond\thip\tniche\tweight"
    cases = [(idx, 47, 62, 0, 0) for idx in range(92)]
    for i in (2, 3, 4, 14, 24, 52):
        for a, b in ((0, 0), (1, 1), (19, 0), (19, 1), (0, 45), (LIMIT, 2)):
            cases.append((i, a, b, 0, 0))
    cases.extend((68, 42, 0, h, 0) for h in range(1, 17))
    cases.extend((68, n, 0, 17, k) for n in (0, 18, 57) for k in range(8))
    for args in cases:
        start = action(machine.memory, *args)
        result = machine.run(WEIGHT, {m.RDI: start})
        yield "\t".join(map(str, (*args, result)))


def probe(machine, delta, nonce, expires, count, charged, attempts, admitted, duplicate):
    clock = (m.pack_date(2026, 1), 1, 123456789)
    stamp = struct.pack("<III", *clock)
    existing = [nonce] if duplicate else []
    m.build(machine, (existing, 10, 0, nonce, None, *clock, 0, 0))
    mem = machine.memory
    first, mapping = ((0xb40, 0x3af0) if not delta else (0x16b0, 0x4660))
    mem.put_bytes(m.CTX+0x60, stamp)
    mem.write(m.CTX+first, 8, attempts)
    mem.write(m.CTX+first+8, 8, admitted)
    mem.put_bytes(m.ADDR_AT, bytes([0x77])*20)
    mem.put_bytes(SP+0x1d0, KEY)
    mem.write(SP+8, 8, m.ADDR_AT)
    mem.write(SP+16, 8, m.CTX)
    mem.write(SP+40, 8, INPUT)
    mem.write(INPUT, 8, int(expires is not None))
    mem.write(INPUT+8, 8, expires or 0)
    action(mem, 14, count, 0, 0, 0)
    mem.write(INPUT+0x148, 8, nonce)
    mem.write(COST+8, 8, charged)
    mem.put_bytes(COST+0x30, bytes(12))
    machine.regs = [m.POISON]*16
    machine.regs[m.RSP], machine.regs[m.R13] = SP, m.FOUT
    seen = []

    def lookup(cpu):
        require(cpu.regs[m.RDI] == m.CTX+mapping, "nonce map")
        require(mem.bytes_at(cpu.regs[m.RSI], 20) == KEY, "ring owner")
        seen.append("ring")
        cpu.regs[m.RAX] = m.SET

    def hash_key(cpu):
        require(cpu.regs[m.RDX] == m.ADDR_AT, "expiry signer")
        seen.append("signer")
        cpu.regs[m.RAX] = 123

    def occupied(cpu):
        cpu.regs[m.RAX] = COST

    machine.slots[0x3be7e80] = lookup
    machine.calls.update({0x4ef4560: hash_key, 0x4eff000: occupied, 0x582c250: occupied})
    pc = 0x5484b6b+delta
    for _ in range(10000):
        if pc in (0x5484df0+delta, 0x5484e05+delta):
            break
        if pc == 0x5484be0+delta:
            require(machine.regs[m.RCX] == m.ADDR_AT and machine.regs[m.R9] == 0, "nonce arguments")
        if pc not in machine.cache:
            machine.cache[pc] = m.decode(machine.read_code, pc)
        pc = machine.step(machine.cache[pc])
    else:
        raise ValueError("path did not terminate")
    success = pc == 0x5484e05+delta
    if not success:
        require(mem.read(m.FOUT, 1) == 15, "outer error byte")
    status = 0x1a2 if success else mem.read(m.FOUT+16, 2)
    require(seen == (["ring", "signer"] if status == 0xd0 else ["ring"]), "call sequence")
    length = mem.read(m.SET+24, 8)
    if length:
        require(length == 1 and mem.read(m.BUF+mem.read(m.SET+16, 8)*8, 8) == nonce, "nonce contents")
    return (hex(status), mem.read(m.CTX+first, 8), mem.read(m.CTX+first+8, 8),
            length, mem.read(COST+8, 8), int(mem.bytes_at(COST+0x30, 12) == stamp))


def expiry_cases(machine):
    yield "entry\tnonce\texpires\tcount\tcharged\tattempts\tadmitted\tduplicate\tstatus\tafter_attempts\tafter_admitted\tlength\tafter_charge\tstamped"
    now = m.clock_ms(m.pack_date(2026, 1), 1, 123456789, m.DEFAULT)
    print("clock", now)
    for delta in (0, 0x8c0):
        for args in [
                (now, None, 3, 7, 3, 2, 0), (now, now, 3, 7, 3, 2, 0),
                (now, now+1, 3, 7, 3, 2, 0), (now, now-1, 3, 7, 3, 2, 0),
                (now, 0, 0, 7, LIMIT, LIMIT, 0), (now, 0, 7, LIMIT-1, 3, 2, 0),
                (now, 0, LIMIT, 0, 3, 2, 0), (now, 0, 3, 7, 3, 2, 1),
                (0, 0, 3, 7, 3, 2, 0), (LIMIT, 0, 3, 7, LIMIT, 2, 0)]:
            values = probe(machine, delta, *args)
            yield "\t".join(map(str, (hex(0x54848e0+delta), *args, *values)))


def main():
    image = m.load_image(expected=TARGET)
    print("RE-005-node115-action-signing", TARGET)
    for va in (0x54848e0, 0x54851a0, WEIGHT, 0x37bdec0, 0x3d38680, 0x4228310, 0x4228080):
        print("FDE", *(hex(v) for v in image.exact_fde(va)))
    machine = m.Machine(image)
    relative = image.relative()
    for slot, target in [(0x64e4f20, WEIGHT), (0x64e8f98, 0x3d38680), (0x64e8fa0, 0x37bdec0),
                         (0x64e7ee8, 0x3be7e80), (0x64e7ef0, m.WRAP), (m.GOT_A, m.SPEC_A), (m.GOT_B, m.SPEC_B)]:
        require(relative[slot] == target, hex(slot))
        machine.memory.statics[slot] = target
    machine.real = {m.WRAP, m.ENTRY, m.SEARCH, m.FOLD, m.SPEC_A, m.SPEC_B, m.INSERT, WEIGHT}
    for name, gen in [("weights.tsv", weight_cases), ("expiry.tsv", expiry_cases)]:
        text = "\n".join(gen(machine)) + "\n"
        path = HERE / name
        if sys.argv[1:] == ["--write"]:
            path.write_text(text)
        require(path.read_text() == text, name)
        print(name, len(text.splitlines())-1)


if __name__ == "__main__":
    main()
