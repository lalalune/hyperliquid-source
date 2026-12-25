"""Static byte origins for the three-key append. No target execution."""
from hashlib import sha256
from pathlib import Path
import subprocess
import capstone as cs

target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = target.read_bytes()
assert sha256(data).hexdigest() == digest
print(digest, cs.__version__, subprocess.check_output(["readelf", "-v"], text=True).splitlines()[0])
frames = subprocess.check_output(["readelf", "-wf", target], text=True).splitlines()
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
ins = {}
for start, end in [(0x595cb30, 0x595e5b8), (0x5acbdf0, 0x5acc192), (0x53eaec0, 0x53eb03d)]:
    frame, = [s for s in frames if " FDE " in s and s.endswith(f"pc={start:016x}..{end:016x}")]
    print(frame)
    # .text at VA 0x1419300, file offset 0x1418300
    body = data[start-4096:end-4096]
    rows = list(decoder.disasm(body, start))
    assert sum(i.size for i in rows) == end-start
    print(len(rows), "instructions", sha256(body).hexdigest())
    ins.update((i.address, i) for i in rows)

for va, i in ins.items():
    if (0x595dc57 <= va < 0x595dc75 or 0x595dcc7 <= va < 0x595dcd0
            or 0x595dd10 <= va < 0x595df3c or 0x595df71 <= va < 0x595df89
            or va in (0x595d6b8, 0x5acbf4d, 0x5acbfac)):
        print(f"{va:x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}")


def origins(length, changed=None):
    # Each tuple is a distinct source byte (row number, key offset).
    # Use disjoint namespaces for pool, stack and destination at current cursor.
    pool, stack, output = 10000, 20000, 30000
    mem = {pool+32*r+8+j: (r, j) for r in range(length) for j in range(20)}
    second = int(length != 1) << 5  # setne al, shl eax,5
    third = second+32
    if third == length << 5:  # cmp rax,r14 / cmove rcx,rsi
        third = 0
    bases = dict(rsp=stack, rdx=pool+8, rsi=pool, rax=second,
                 r8=stack+0xe8, rcx=pool+third, r13=output)
    registers = {}
    writes = {}

    def location(op):
        m = op.mem
        addr = bases[i.reg_name(m.base)] + m.disp
        if m.index:
            addr += bases[i.reg_name(m.index)] * m.scale
        return range(addr, addr+op.size)

    # Only the key-bearing moves. The count words are disjoint from these loads.
    for lo, hi in [(0x595dd36, 0x595dd4b), (0x595dd69, 0x595dd83),
                   (0x595dd9e, 0x595ddaf), (0x595de50, 0x595de96),
                   (0x595deb6, 0x595def4)]:
        if lo == 0x595deb6:
            bases["rax"] = 0  # output already includes 20*rbp
        while lo < hi:
            i = ins[lo]
            if changed == lo:
                raw = bytearray(i.bytes)
                raw[-1] ^= 1  # displace one memory operand by one byte
                i, = decoder.disasm(bytes(raw), lo)
            lo += i.size
            if i.mnemonic == "lea":
                continue
            assert i.mnemonic.startswith("mov")
            dst, src = i.operands
            assert dst.size == src.size
            if src.type == cs.CS_OP_MEM:
                registers[dst.reg] = [mem.get(a) for a in location(src)]
            else:
                for a, label in zip(location(dst), registers[src.reg], strict=True):
                    if a >= output:
                        writes[a] = writes.get(a, 0)+1
                        if a in mem:
                            assert label == mem[a], "inconsistent overlap"
                    mem[a] = label
        assert lo == hi
    assert set(writes) == set(range(output, output+60))
    assert [a-output for a in sorted(writes) if writes[a] == 2] == list(range(44, 48))
    return [mem[a] for a in range(output, output+60)]


for n in (1, 2, 3, 4, 20, 21):
    labels = origins(n)
    assert labels == [(k % n, j) for k in range(3) for j in range(20)]
    print("length", n, "origins", labels[::20], "60/60 bytes; duplicate writes agree at 44..47")
for va in (0x595dd69, 0x595dd79, 0x595debe):
    try:
        corrupt = origins(2, va)
    except AssertionError:
        print(hex(va), "displacement corruption broke store invariant")
    else:
        assert corrupt != origins(2)
        print(hex(va), "displacement corruption changed key origins")

for va, branch, dest in [
    (0x595dd1b, "je", 0x595de1f), (0x595ddce, "jne", 0x595df12),
    (0x595df1e, "jae", 0x595df71), (0x595df32, "call", 0x53eaec0),
    (0x595df37, "jmp", 0x595ddd4), (0x595df84, "jmp", 0x595ddd4),
    (0x595ddf0, "jne", 0x595de50), (0x595de03, "je", 0x595de3d),
]:
    assert ins[va].mnemonic == branch and ins[va].operands[0].imm == dest
    assert dest in ins
print("8/8 control transfers land on expected instruction boundaries")
