"""Static #115 projection. Run from repository root."""
import io
import struct
import sys
from hashlib import sha256
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError("requires assertions")
data = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest)
elf = ELFFile(io.BytesIO(data))
text = elf.get_section_by_name(".text")
fdes = {r["start"]: r["end"] for r in eh_frame_records(data)[1]}
slots = {0x64e6ad8: 0x446b3f0, 0x64e7c88: 0x448d1f0,
         0x64e7c90: 0x448d3b0, 0x64e7c98: 0x448cd50}
rela = {a: (t, b) for a, t, b in struct.iter_unpack(
    "<QQq", elf.get_section_by_name(".rela.dyn").data()) if a in slots}
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def read(addr, size):
    off = addr - text["sh_addr"]
    assert 0 <= off <= text["sh_size"] - size
    start = text["sh_offset"] + off
    return data[start:start+size]


def trace(base, body, bindings, log=False):
    ins = {i.address-base: i for i in md.disasm(body, base)}
    assert sum(i.size for i in ins.values()) == 4040
    writes = [k for k, i in ins.items() if k < 0x4e4 and
              any(i.reg_name(r) in ("rbp", "ebp", "bp", "bpl") for r in i.regs_access()[1])]
    assert writes == [0x17]
    assert ins[0x17].op_str == "rbp, 0x8000000000000000"
    if log:
        print(hex(base), hex(fdes[base]), sha256(body).hexdigest())
        for k, i in ins.items():
            if k == 0x17 or 0x4dc <= k < 0x5fd:
                print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    def op(k):
        i = ins[k]
        return i.mnemonic + " " + i.op_str

    def branch(k, mnemonic, dst):
        assert op(k) == f"{mnemonic} {base+dst:#x}", op(k)

    def call(k, slot):
        i = ins[k]
        assert i.mnemonic == "call" and i.bytes[:2] == b"\xff\x15"
        assert i.address + i.size + i.disp == slot
        assert bindings[slot] == (8, slots[slot])
        if log:
            print(f"call {i.address:#x} field {i.address+2:#x} slot {slot:#x} -> {slots[slot]:#x}")

    assert [op(k) for k in ins if 0x4dc <= k < 0x4f7] == [
        "mov rcx, qword ptr [rsp + 0x150]", "xor rbp, rcx", "test rcx, rcx",
        "mov r13d, 5", "cmovs r13, rbp", "test r13, r13"]
    branch(0x4f7, "je", 0x56b)
    assert op(0x4f9) == "cmp r13, 1"
    branch(0x4fd, "je", 0x53a)
    assert op(0x4ff) == "cmp r13, 2"
    branch(0x503, "jne", 0x5fd)
    for k, slot in [(0x509, 0x64e7c88), (0x53a, 0x64e7c90), (0x56b, 0x64e7c98)]:
        assert op(k) == "movzx ebx, byte ptr [rsp + 0x158]"
        assert op(k+8) == "mov rdi, qword ptr [rsp + 0x90]"
        call(k+16, 0x64e6ad8)
        assert [op(j) for j in ins if k+22 <= j < k+41] == [
            "movzx ecx, bl", "lea rdi, [rsp + 0x10]",
            "lea rdx, [rsp + 0x130]", "mov rsi, rax"]
        call(k+41, slot)
        if k != 0x56b:
            branch(k+47, "jmp", 0x59a)
    assert op(0x59a) == "cmp word ptr [rsp + 0x10], 0x1a2"
    branch(0x5a1, "jne", 0x5ac)
    assert op(0x5a3) == "mov byte ptr [r14], 0xe"
    branch(0x5a7, "jmp", 0x94e)
    for j in range(7):
        offset = (j+1)*16
        moves = [op(k) for k in ins if 0x5ac <= k < 0x5f4]
        load = next(m for m in moves if m.endswith(f"[rsp + {offset:#x}]"))
        reg = load.split()[1].rstrip(",")
        store = next(m for m in moves if m.endswith(f"[r14 + {offset:#x}], {reg}"))
        assert moves.index(load) < moves.index(store)
        assert all(reg not in m for m in moves[moves.index(load)+1:moves.index(store)])
    assert op(0x5f4) == "mov byte ptr [r14], 0xf"
    branch(0x5f8, "jmp", 0x94e)


for va, n in zip(slots.values(), [113, 444, 444, 822]):
    assert fdes[va] == va+n
    print(hex(va), n, sha256(read(va, n)).hexdigest())
for address, offset in [(0x448d38a, 0), (0x448d54a, 1)]:
    i = next(md.disasm(read(address, 4), address))
    print(hex(address), i.bytes.hex(), i.mnemonic, i.op_str)
    assert i.mnemonic == "mov" and i.disp == offset and i.op_str.endswith(", bpl")

for base in (0x2c4d2f0, 0x55b8420, 0x55b93f0):
    assert fdes[base] == base+4040
    body = read(base, 4040)
    trace(base, body, rela, True)
    for pos in (0x4fc, 0x596, 0x59f, 0x5f7, None):
        bad = bytearray(body)
        bindings = rela.copy()
        if pos is None:
            bindings[0x64e7c90] = rela[0x64e7c88]
        else:
            bad[pos] ^= 1
        try:
            trace(base, bytes(bad), bindings)
        except AssertionError:
            print("rejected", hex(pos) if pos else "swapped writer")
        else:
            raise ValueError("mutation survived")
print("callers=3 writer_calls=9 row_calls=9 rejected=15")
