"""Static #115 lookup witnesses. Run at the repository root."""
import hashlib
import runpy
from pathlib import Path
import capstone

data = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3927", digest, "Capstone", capstone.__version__)
api = runpy.run_path("research/work-items/RE-001-node115-registry-row-labels/verify.py")
image = api["Image"](data)
rel = image.relocs()
_, fdes = api["eh_frame_records"](data, image.sections)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
rows = {}
for start, end in [(0x595b520, 0x595bc3a), (0x5152d00, 0x515313a)]:
    assert [(f["start"], f["end"]) for f in fdes if f["start"] < end and f["end"] > start] == [(start, end)]
    raw = image.get(start, end-start)
    ins = list(decoder.disasm(raw, start))
    assert sum(i.size for i in ins) == len(raw)
    print("FDE", hex(start), hex(end), len(ins), hashlib.sha256(raw).hexdigest())
    rows.update({i.address: i for i in ins})

def verify(read, log=False):
    def check(addr, expected):
        i = next(decoder.disasm(read(addr, rows[addr].size), addr))
        if log:
            print(hex(addr), i.bytes.hex(), i.mnemonic, i.op_str)
        if i.mnemonic + " " + i.op_str != expected:
            raise ValueError(hex(addr))
    for addr, slot, callee in [(0x595b553, 0x64e0968, 0x1501290), (0x595b6a5, 0x64e09d0, 0x15021d0)]:
        check(addr, f"call qword ptr [rip + {slot-addr-6:#x}]")
        assert rel[slot][:2] == (8, callee)
        if log:
            print(hex(slot), "RELATIVE", hex(callee))
    for a, op in [
        (0x595b55e, "cmp dword ptr [rsp + 8], 1"),
        (0x595b563, "jne 0x595b572"), (0x595b58a, "je 0x595b776"),
        (0x595b5c0, "movzx esi, word ptr [rax + 0x112]"),
        (0x595b5c7, "mov rax, qword ptr [rax + rsi*8 + 0x118]"),
        (0x595b66e, "movzx ecx, word ptr [rax + 0x112]"),
        (0x595b678, "je 0x595b776"), (0x595b67e, "lea rcx, [rcx + rcx*2]"),
        (0x595b682, "lea rax, [rax + rcx*8]"), (0x595b686, "add rax, -0x10"),
        (0x595b698, "mov rsi, qword ptr [rax + 8]"),
        (0x595b69c, "mov rdx, qword ptr [rax + 0x10]"),
        (0x595b6b0, "cmp dword ptr [rsp + 0x50], 1"), (0x595b6b5, "je 0x595b7fb"),
        (0x595b726, "call 0x5152d00"), (0x5152d17, "dec rax"),
        (0x5152f38, "lea rax, [r15 - 1]"),
        (0x5153035, "lea rax, [rax + rax*2]"),
        (0x595b736, "jo 0x595b951"), (0x595b746, "cmp r15, 4"),
        (0x595b74a, "jb 0x595b8da"), (0x595b750, "mov eax, dword ptr [rip - 0x55018d2]"),
        (0x595b756, "cmp eax, dword ptr [r14 + r15 - 4]"),
        (0x595b75b, "jne 0x595b8da"), (0x595b774, "jmp 0x595b720"),
        (0x595b93c, "test r15, r15")]:
        check(a, op)
    suffix = read(0x595b756 - 0x55018d2, 4)
    if suffix != b".lz4":
        raise ValueError("suffix")
    if log:
        print("0x459e84", suffix.hex(), suffix)

verify(image.get, True)
for address, byte in [(0x595b686, 0xf8), (0x595b746, 3), (0x595b774, 0xab), (0x459e84, 0x35)]:
    def changed(a, n):
        raw = image.get(a, n)
        return raw[:-1] + bytes([byte]) if a == address else raw
    try:
        verify(changed)
    except ValueError as err:
        assert str(err) == ("suffix" if address == 0x459e84 else hex(address))
        print("rejected", hex(address), "final byte", hex(byte))
    else:
        raise AssertionError(hex(address))
