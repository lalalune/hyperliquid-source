"""Static #115 recheck. Run from repository root."""
import hashlib
import subprocess
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("enable assertions")
binary = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(binary.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
bounds = {
    0x5afa3b0: 0x5afa5cf, 0x5373e40: 0x5374b63,
    0x53485b0: 0x534874a, 0x5349140: 0x53492dc,
    0x36c7f70: 0x36c8424, 0x5246b60: 0x5246eb1,
    0x422e0f0: 0x422e273, 0x2376960: 0x2376ca2,
}
frames = subprocess.check_output(["readelf", "-wf", binary])
bodies = {}
with binary.open("rb") as f:
    elf = ELFFile(f)
    assert elf["e_machine"] == "EM_X86_64"
    for lo, hi in bounds.items():
        assert f"pc={lo:016x}..{hi:016x}".encode() in frames
        offset, = elf.address_offsets(lo, hi-lo)
        f.seek(offset)
        bodies[lo] = f.read(hi-lo)
        print(f"FDE {lo:x}..{hi:x} file={offset:x}", hashlib.sha256(bodies[lo]).hexdigest())

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
checks = {
    0x5afa3d4: "call 0x5373e40",
    0x5374138: "cmp r9, 2", 0x537413c: "jne 0x53741b0",
    0x537418a: "lea rax, [rbp + 0x60]", 0x53741b8: "call 0x513cef0",
    0x53741ce: "mov r8, qword ptr [rsp + 8]",
    0x5374241: "imul rdi, rcx, 0x68",
    0x537428d: "mov rdi, r13", 0x5374295: "call 0x53485b0",
    0x53485fa: "call 0x5b81970", 0x53742a5: "mov rdx, r13",
    0x53742a8: "call 0x36c7f70", 0x36c82e4: "call 0x422e0f0",
    0x53742ad: "mov r14d, eax", 0x53742b0: "mov rdi, r13",
    0x53742b3: "call 0x5246b60", 0x53742b8: "test r14b, r14b",
    0x53742bb: "je 0x5374130", 0x53742c1: "mov r8, qword ptr [rsp + 8]",
    0x53742c9: "add rcx, 0x20", 0x53742db: "jne 0x5374310",
    0x537434c: "lea rdi, [rdx + rdx*2]", 0x5374350: "shl rdi, 5",
    0x53743b1: "call 0x5349140", 0x534918a: "call 0x5b7b900",
    0x53743b6: "movsd xmm0, qword ptr [rsp + 0xc0]",
    0x53743bf: "xorpd xmm1, xmm1", 0x53743c3: "ucomisd xmm0, xmm1",
    0x53743c7: "mov bl, 1", 0x53743d1: "jne 0x537441e",
    0x53743d3: "jp 0x537441e", 0x53747d0: "seta bl",
    0x537482f: "je 0x5374130",
}

def verify(data, verbose=False):
    ins = {}
    for start, raw in data.items():
        seq = list(md.disasm(raw, start))
        assert sum(i.size for i in seq) == len(raw)
        ins.update((i.address, i) for i in seq)
    for va, expected in checks.items():
        i = ins[va]
        if verbose:
            print(f"{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
        assert i.mnemonic + " " + i.op_str == expected, hex(va)

    # Enumerate both outcomes of each local conditional. No exceptions.
    def walk(pc, stop, calls=()):
        if pc == stop:
            return [calls]
        assert pc in ins and pc < stop, hex(pc)
        i = ins[pc]
        if i.group(cs.CS_GRP_CALL):
            calls += (pc,)
        paths = []
        if i.group(cs.CS_GRP_JUMP):
            dest = i.operands[0].imm
            assert pc < dest <= stop
            paths.extend(walk(dest, stop, calls))
            if i.mnemonic == "jmp":
                return paths
        assert not i.group(cs.CS_GRP_RET)
        return paths + walk(pc+i.size, stop, calls)

    for start, stop, expected in [
        (0x53741ce, 0x53742bb, (0x5374295, 0x53742a8, 0x53742b3)),
        (0x53742c1, 0x53743c3, (0x53743b1,)),
    ]:
        paths = walk(start, stop)
        assert set(paths) == {expected}
        if verbose:
            print(f"{start:x}..{stop:x} paths={len(paths)} calls=",
                  [hex(x) for x in expected])

verify(bodies, True)
base = 0x5373e40
for address in [0x53742bc, 0x53743b2, 0x53742cc, 0x53743d3]:
    altered = bytearray(bodies[base])
    altered[address-base] ^= 1
    try:
        verify({**bodies, base: altered})
    except AssertionError as error:
        print(f"rejected xor1 at {address:x}", error)
    else:
        raise AssertionError(hex(address))
