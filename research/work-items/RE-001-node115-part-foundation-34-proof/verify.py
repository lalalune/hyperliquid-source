"""Run from repository root. Only locally compiled Rust is executed."""
import hashlib
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("assertions required")
packet = Path(__file__).resolve().parent
src = Path("src/node115-daycount-date/src")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda b: hashlib.sha256(b).hexdigest()
assert sha((src/"lib.rs").read_bytes()) == "1c886a59338eba55c204105527505e47f8e6247b7bc86e9e67b77be069567087"
assert sha((src/"millis.rs").read_bytes()) == "b2efa67080a34d5af67ed0146013e7a8301fe14b5d9c752e1272dd1615ae0dc5"
f = open("artifacts/node/115/hl-node", "rb")
assert sha(f.read()) == digest
print("RE-001 #3906 node115", digest, "capstone", cs.__version__, "elftools", elftools.__version__)
elf = ELFFile(f)
dw = elf.get_dwarf_info()
s = dw.eh_frame_sec
frames = CallFrameInfo(s.stream, s.size, s.address, dw.structs, for_eh_frame=True)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


EXPECTED_OFFLINE_EXACT = ['RE-001 #3906 node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7 elftools 0.32', 'FDE e5e270 [3d4f490,3d4f57f) 239B 60ins 19e6bf4e9f99c14e27251c6f84d6f901558a8a8a35fcb5f3d4e00bd35d36c2ca', 'FDE cbee04 [1628f50,16290ca) 378B 92ins 3e1c87803439d929d85b9ff77ea4ba6fca238fe6584dfdcea4ea56e4a353581d', 'FDE cb7c70 [1567a50,1567ac8) 120B 28ins 4b8199160c11414316fe829c5e1512b384feb3c4b73b87b0abac132c92e30d99', 'corrupt RELA addend 1628f51 rejected: date relocation mismatch', 'slot 64dfff0 R_X86_64_RELATIVE -> 1628f50', '3d4f490 4157 push r15', '3d4f492 4156 push r14', '3d4f494 4154 push r12', '3d4f496 53 push rbx', '3d4f497 4883ec18 sub rsp, 0x18', '3d4f49b 4889fb mov rbx, rdi', '3d4f49e 4889f0 mov rax, rsi', '3d4f4a1 48c1e803 shr rax, 3', '3d4f4a5 48b9cff753e3a59bc420 movabs rcx, 0x20c49ba5e353f7cf', '3d4f4af 48f7e1 mul rcx', '3d4f4b2 4989d6 mov r14, rdx', '3d4f4b5 49c1ee04 shr r14, 4', '3d4f4b9 48b953a29c41918b3000 movabs rcx, 0x308b91419ca253', '3d4f4c3 4c89f0 mov rax, r14', '3d4f4c6 48f7e1 mul rcx', '3d4f4c9 4889742410 mov qword ptr [rsp + 0x10], rsi', '3d4f4ce 48b8ffcbace87cf59202 movabs rax, 0x292f57ce8accbff', '3d4f4d8 4839c6 cmp rsi, rax', '3d4f4db 0f8780000000 ja 0x3d4f561', '3d4f4e1 4989f7 mov r15, rsi', '3d4f4e4 4989d4 mov r12, rdx', '3d4f4e7 4889f0 mov rax, rsi', '3d4f4ea 48c1e80a shr rax, 0xa', '3d4f4ee 48b9ef99fe3ad4b53100 movabs rcx, 0x31b5d43afe99ef', '3d4f4f8 48f7e1 mul rcx', '3d4f4fb 48c1ea06 shr rdx, 6', '3d4f4ff 8dba3bf90a00 lea edi, [rdx + 0xaf93b]', '3d4f505 ff15e50a7902 call qword ptr [rip + 0x2790ae5]', '3d4f50b 85c0 test eax, eax', '3d4f50d 7452 je 0x3d4f561', '3d4f50f 4169cee8030000 imul ecx, r14d, 0x3e8', '3d4f516 4129cf sub r15d, ecx', '3d4f519 4169cf40420f00 imul ecx, r15d, 0xf4240', '3d4f520 49c1ec06 shr r12, 6', '3d4f524 4969d480510100 imul rdx, r12, 0x15180', '3d4f52b 4929d6 sub r14, rdx', '3d4f52e 89442404 mov dword ptr [rsp + 4], eax', '3d4f532 4489742408 mov dword ptr [rsp + 8], r14d', '3d4f537 894c240c mov dword ptr [rsp + 0xc], ecx', '3d4f53b 8b4c2404 mov ecx, dword ptr [rsp + 4]', '3d4f53f 488b442408 mov rax, qword ptr [rsp + 8]', '3d4f544 894b04 mov dword ptr [rbx + 4], ecx', '3d4f547 66b9a201 mov cx, 0x1a2', '3d4f54b 48894308 mov qword ptr [rbx + 8], rax', '3d4f54f 66890b mov word ptr [rbx], cx', '3d4f552 4889d8 mov rax, rbx', '3d4f555 4883c418 add rsp, 0x18', '3d4f559 5b pop rbx', '3d4f55a 415c pop r12', '3d4f55c 415e pop r14', '3d4f55e 415f pop r15', '3d4f560 c3 ret', '3d4f561 4889e7 mov rdi, rsp', '3d4f564 488d742410 lea rsi, [rsp + 0x10]', '3d4f569 e8e28481fd call 0x1567a50', '3d4f56e 833c2401 cmp dword ptr [rsp], 1', '3d4f572 75c7 jne 0x3d4f53b', '3d4f574 488b442408 mov rax, qword ptr [rsp + 8]', '3d4f579 66b98900 mov cx, 0x89', '3d4f57d ebcc jmp 0x3d4f54b', '1567ab6 48894308 mov qword ptr [rbx + 8], rax', '1567aba c70301000000 mov dword ptr [rbx], 1', '1567ac7 c3 ret', 'divisor 125 excess 19 max numerator 2305843009213693951', 'divisor 86400 excess 27776 max numerator 185480451503999', 'divisor 84375 excess 62201 max numerator 181133253421874', '0 date a201a5a51a40f600000000000000000000', '999 date a201a5a51a40f60000000000c0878b3b00', '1000 date a201a5a51a40f600010000000000000000', '86399999 date a201a5a51a40f6007f510100c0878b3b00', '86400000 date a201a5a52a40f600000000000000000000', '8210266876799999 date a201a5a5ded6ff7f7f510100c0878b3b00', '8210266876800000 zero 8900a5a5a5a5a5a5ef71cbee0539ddab01', '185480451503999999 zero 8900a5a5a5a5a5a51056d4be48e752a901', '185480451504000000 guard 8900a5a5a5a5a5a5ef51d4be48e752a901', '18446744073709551615 guard 8900a5a5a5a5a5a5106287a9cbed3f5401', 'rustc 1.95.0 (59807616e 2026-04-14)', "155295 inputs x2 {'date': 302754, 'zero': 7832, 'guard': 4} mismatches 0 output sha256 4158ff4c379982d1666f36d2a5d88468d51a71d5befa2ef0fe4a25ea28d503b6", 'corrupt nanos multiplier rejected 302200 mismatches first ms=999']

def offline_exact_mismatch(value):
    return None if list(value) == EXPECTED_OFFLINE_EXACT else 'offline.txt'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if offline_exact_mismatch((_packet / 'offline.txt').read_text().splitlines()):
        raise SystemExit('offline.txt exact mismatch')

_exact_packet_check()

def read(va, n):
    off, = elf.address_offsets(va, n)
    f.seek(off)
    return f.read(n)


def body(fde, start, size, expected):
    h = frames._parse_entry_at(fde - s.address).header
    assert (h.initial_location, h.address_range) == (start, size)
    data = read(start, size)
    assert sha(data) == expected
    ins = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in ins.values()) == size
    print(f"FDE {fde:x} [{start:x},{start+size:x}) {size}B {len(ins)}ins", expected)
    return ins


a = body(0xe5e270, 0x3d4f490, 239, "19e6bf4e9f99c14e27251c6f84d6f901558a8a8a35fcb5f3d4e00bd35d36c2ca")
d = body(0xcbee04, 0x1628f50, 378, "3e1c87803439d929d85b9ff77ea4ba6fca238fe6584dfdcea4ea56e4a353581d")
h = body(0xcb7c70, 0x1567a50, 120, "4b8199160c11414316fe829c5e1512b384feb3c4b73b87b0abac132c92e30d99")


def rip(i):
    mem = i.operands[-1].mem
    assert mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + mem.disp


slot = rip(a[0x3d4f505])
assert slot == 0x64dfff0


def check_slot(data):
    records = struct.iter_unpack("<QQq", data)
    if [(ty, x) for off, ty, x in records if off == slot] != [(8, 0x1628f50)]:
        raise ValueError("date relocation mismatch")


rela = elf.get_section_by_name(".rela.dyn").data()
check_slot(rela)
entry = bytearray(struct.pack("<QQq", slot, 8, min(d)))
pos = rela.index(entry)
assert pos % 24 == 0
entry[16] ^= 1
try:
    check_slot(entry)
except ValueError as exc:
    print("corrupt RELA addend 1628f51 rejected:", exc)
else:
    raise AssertionError("corrupt relocation accepted")
print(f"slot {slot:x} R_X86_64_RELATIVE -> 1628f50")
assert a[0x3d4f569].operands[0].imm == min(h)
assert rip(d[0x1628fb5]) == 0x46bcaa and rip(d[0x162905b]) == 0x46be3b
starts = read(0x46bcaa, 401)
flags = read(0x46be3b, 400)
for ins in (a, h):
    todo, seen = [min(ins)], set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.group(cs.CS_GRP_JUMP):
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("ret", "jmp"):
            todo.append(pc + i.size)
    assert seen == set(ins)
for i in [*a.values(), h[0x1567ab6], h[0x1567aba], h[0x1567ac7]]:
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def imm(pc):
    return a[pc].operands[-1].imm


limit = imm(0x3d4f4ce)
epoch = a[0x3d4f4ff].operands[1].mem.disp
assert limit == (2**31 - epoch) * 86400000 - 1
m1, m2, m3 = map(imm, (0x3d4f4a5, 0x3d4f4b9, 0x3d4f4ee))
for m, div, shift, bound in [(m1, 125, 68, 2**61-1),
                             (m2, 86400, 70, limit//1000),
                             (m3, 84375, 70, limit >> 10)]:
    delta = m * div - (1 << shift)
    assert delta >= 0 and delta * bound < 1 << shift
    print("divisor", div, "excess", delta, "max numerator", bound)


def expected(ms, fill):
    out = bytearray([fill]*16)
    sec = ((ms >> 3) * m1) >> 68
    if ms <= limit:
        raw = (((ms >> 10) * m3) >> 70) + epoch
        if raw + 365 < 2**31:
            cycle, rem = divmod(raw + 365, 146097)
            y, r = divmod(rem, 365)
            if r < starts[y]:
                y -= 1
                r += 365
            year = cycle*400 + y
            ordinal = r - starts[y] + 1
            if year <= 262142:
                packed = (year << 13) | (ordinal << 4) | flags[y]
                assert packed & 0x1ff8 < 0x16e1
                sub = ((ms - sec*imm(0x3d4f50f)) & 0xffffffff)*imm(0x3d4f519)
                sod = sec - ((sec*m2) >> 70)*imm(0x3d4f524)
                struct.pack_into("<H", out, 0, imm(0x3d4f547))
                struct.pack_into("<III", out, 4, packed, sod, sub)
                return bytes(out)+b"\0", "date"
        path = "zero"
    else:
        path = "guard"
    struct.pack_into("<H", out, 0, imm(0x3d4f579))
    struct.pack_into("<Q", out, 8, ms ^ 0xabc0123456789def)
    return bytes(out)+b"\1", path


cut = 8210266876800000
edges = [0, 999, 1000, 86399999, 86400000, cut-1, cut, limit, limit+1, 2**64-1]
cases = set(edges)
for i in range(146097):
    cases.add(i*86400000 + (i*7919 % 86400000))
for i in range(1000):
    cases.add(cut-1000+i)
for i in range(4096):
    cases.add(i*cut//4096)
    cases.add(i*limit//4096)
inputs, outputs = bytearray(), bytearray()
counts = dict(date=0, zero=0, guard=0)
for ms in sorted(cases):
    for fill in (0xa5, 0x5a):
        inputs.extend(struct.pack("<QB", ms, fill))
        result, branch = expected(ms, fill)
        outputs.extend(result)
        counts[branch] += 1
        if ms in edges and fill == 0xa5:
            print(ms, branch, result.hex())
assert expected(cut-1, 0)[1] == "date" and expected(cut, 0)[1] == "zero"
rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust+["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as td:
    tmp = Path(td)
    core = tmp/"libnode115_daycount_date.rlib"
    unit = tmp/"libmillis.rlib"
    exe = tmp/"probe"
    build = rust + ["--edition=2024", "-O", "-Cpanic=abort"]
    subprocess.run(build + ["--crate-name=node115_daycount_date", "--crate-type=rlib",
                            src/"lib.rs", "-o", core], check=True)

    def run(path):
        subprocess.run(build + ["--crate-name=millis", "--crate-type=rlib", path,
                                "--extern", f"node115_daycount_date={core}", "-o", unit], check=True)
        subprocess.run(build + [packet/"probe.rs", "-L", tmp, "--extern",
                                f"millis={unit}", "-o", exe], check=True)
        data = subprocess.check_output([exe], input=inputs)
        assert len(data) == len(outputs)
        return [i//17 for i in range(0, len(data), 17) if data[i:i+17] != outputs[i:i+17]]

    source = src/"millis.rs"
    bad = run(source)
    print(len(cases), "inputs x2", counts, "mismatches", len(bad), "output sha256", sha(outputs))
    assert not bad
    mutant = tmp/"bad.rs"
    mutant.write_text(source.read_text().replace("1_000_000", "1_000_001"))
    bad = run(mutant)
    assert bad and struct.unpack_from("<Q", inputs, 9*bad[0])[0] == 999
    print("corrupt nanos multiplier rejected", len(bad), "mismatches first ms=999")
