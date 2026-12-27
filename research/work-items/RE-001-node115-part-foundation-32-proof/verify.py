"""Run at checkout root. Only the locally built Rust probe is executed."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from subprocess import run
from tempfile import TemporaryDirectory

import capstone
from elftools.elf.elffile import ELFFile

EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #3906 node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', 'FDE f71390 [534f7a0,5350b9a) 1165 instructions f62a09d3e04cbe5b89b05578bb1715f634799a9e41ee4d205d7fbca1fca7146e', 'FDE f7dfbc [5434bb0,5434c2f) 49 instructions 4a021dbd4e8c12f7758be77760ec0e777966aaf3de048ed2fbda0f3e27c1e4ec', '534f7ac 4989f6 mov r14, rsi', '534f7af 4889fb mov rbx, rdi', '534f7b2 4889e7 mov rdi, rsp', '534f7b5 ba01000000 mov edx, 1', '534f7ba e8b18159ff call 0x48e7970', '534f7bf 0fb60c24 movzx ecx, byte ptr [rsp]', '534f7c3 0fb6442401 movzx eax, byte ptr [rsp + 1]', '534f7c8 80f909 cmp cl, 9', '534f7cb 7552 jne 0x534f81f', '534f7cd 0fb6c0 movzx eax, al', '534f7d0 89c0 mov eax, eax', '534f7d2 488d0d2b135dfb lea rcx, [rip - 0x4a2ecd5]', '534f7d9 48630481 movsxd rax, dword ptr [rcx + rax*4]', '534f7dd 4801c8 add rax, rcx', '534f7e0 ffe0 jmp rax', 'selector 18 entry 6bf9a204 -> 535046f', '535046f 4889e7 mov rdi, rsp', '5350472 4c89f6 mov rsi, r14', '5350475 e836470e00 call 0x5434bb0', '535047a 803c2409 cmp byte ptr [rsp], 9', '535047e 750c jne 0x535048c', '5350480 48c70326000000 mov qword ptr [rbx], 0x26', '5350487 e9b6060000 jmp 0x5350b42', 'selector 40 entry 4df4a204 -> 534ff51', '534ff51 4889e7 mov rdi, rsp', '534ff54 4c89f6 mov rsi, r14', '534ff57 e8544c0e00 call 0x5434bb0', '534ff5c 803c2409 cmp byte ptr [rsp], 9', '534ff60 0f8526050000 jne 0x535048c', '534ff66 48c7033c000000 mov qword ptr [rbx], 0x3c', '534ff6d e9d00b0000 jmp 0x5350b42', 'selector 79 entry a7eea204 -> 534f9ab', '534f9ab 4889e7 mov rdi, rsp', '534f9ae 4c89f6 mov rsi, r14', '534f9b1 e8fa510e00 call 0x5434bb0', '534f9b6 803c2409 cmp byte ptr [rsp], 9', '534f9ba 0f85cc0a0000 jne 0x535048c', '534f9c0 48c70363000000 mov qword ptr [rbx], 0x63', '534f9c7 e976110000 jmp 0x5350b42', 'selector 113 entry 61f0a204 -> 534fb65', '534fb65 4889e7 mov rdi, rsp', '534fb68 4c89f6 mov rsi, r14', '534fb6b e840500e00 call 0x5434bb0', '534fb70 803c2409 cmp byte ptr [rsp], 9', '534fb74 0f8512090000 jne 0x535048c', '534fb7a 48c70385000000 mov qword ptr [rbx], 0x85', '534fb81 e9bc0f0000 jmp 0x5350b42', '535048c 0f100424 movups xmm0, xmmword ptr [rsp]', '5350490 0f104c2410 movups xmm1, xmmword ptr [rsp + 0x10]', '5350495 0f114b18 movups xmmword ptr [rbx + 0x18], xmm1', '5350499 0f114308 movups xmmword ptr [rbx + 8], xmm0', '535049d 48c70386000000 mov qword ptr [rbx], 0x86', '53504a4 e999060000 jmp 0x5350b42', '5350b42 4889d8 mov rax, rbx', '5350b45 4881c4f0000000 add rsp, 0xf0', '5350b4c 5b pop rbx', '5350b4d 415e pop r14', '5350b4f 415f pop r15', '5350b51 c3 ret', '5434bb0 488b4618 mov rax, qword ptr [rsi + 0x18]', '5434bb4 4885c0 test rax, rax', '5434bb7 7421 je 0x5434bda', '5434bb9 488b5610 mov rdx, qword ptr [rsi + 0x10]', '5434bbd 48ffc8 dec rax', '5434bc0 0fb60a movzx ecx, byte ptr [rdx]', '5434bc3 48ffc2 inc rdx', '5434bc6 48895610 mov qword ptr [rsi + 0x10], rdx', '5434bca 48894618 mov qword ptr [rsi + 0x18], rax', '5434bce b002 mov al, 2', '5434bd0 84c9 test cl, cl', '5434bd2 780a js 0x5434bde', '5434bd4 31d2 xor edx, edx', '5434bd6 89ce mov esi, ecx', '5434bd8 eb40 jmp 0x5434c1a', '5434bda 31c0 xor eax, eax', '5434bdc eb3c jmp 0x5434c1a', '5434bde b2e0 mov dl, 0xe0', '5434be0 80f9df cmp cl, 0xdf', '5434be3 7604 jbe 0x5434be9', '5434be5 89ce mov esi, ecx', '5434be7 eb31 jmp 0x5434c1a', '5434be9 80f990 cmp cl, 0x90', '5434bec 7309 jae 0x5434bf7', '5434bee 80e10f and cl, 0xf', '5434bf1 b280 mov dl, 0x80', '5434bf3 89ce mov esi, ecx', '5434bf5 eb23 jmp 0x5434c1a', '5434bf7 80f9a0 cmp cl, 0xa0', '5434bfa 7309 jae 0x5434c05', '5434bfc 80e10f and cl, 0xf', '5434bff b290 mov dl, 0x90', '5434c01 89ce mov esi, ecx', '5434c03 eb15 jmp 0x5434c1a', '5434c05 89ce mov esi, ecx', '5434c07 4080e61f and sil, 0x1f', '5434c0b b2a0 mov dl, 0xa0', '5434c0d 80f9c0 cmp cl, 0xc0', '5434c10 7208 jb 0x5434c1a', '5434c12 89ca mov edx, ecx', '5434c14 7504 jne 0x5434c1a', '5434c16 c60709 mov byte ptr [rdi], 9', '5434c19 c3 ret', '5434c1a 8807 mov byte ptr [rdi], al', '5434c1c 885701 mov byte ptr [rdi + 1], dl', '5434c1f 40887702 mov byte ptr [rdi + 2], sil', '5434c23 488d0546b60701 lea rax, [rip + 0x107b646]', '5434c2a 48894708 mov qword ptr [rdi + 8], rax', '5434c2e c3 ret', 'rejected mutated output +2 source SIL -> DL', 'binary-derived selector=store 18=38 40=60 79=99 113=133', 'Empty input: all 256 SIL values passed with fixed data pointer 0x1278', 'Rust caller: 16 selected cases and 3 out-of-scope controls passed']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


if not __debug__:
    raise SystemExit("requires Python assertions")

packet = Path(__file__).resolve().parent
source = Path("src/node115-byte-prefix-step-projection/lib.rs")
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha256(target.read_bytes()).hexdigest() == digest
print("RE-001 #3906 node115", digest, "capstone", capstone.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
with target.open("rb") as stream:
    elf = ELFFile(stream)
    sections = [elf.get_section_by_name(n) for n in (".eh_frame", ".text", ".rodata")]

    def read(va, size):
        for section in sections:
            offset = va - section["sh_addr"]
            if 0 <= offset <= section["sh_size"] - size:
                stream.seek(section["sh_offset"] + offset)
                return stream.read(size)
        raise ValueError(hex(va))

    def decode(va, data):
        return {i.address: i for i in md.disasm(data, va)}

    def body(fde, start, end):
        length, delta, rel, size = unpack_from("<IIiI", read(fde, 16))
        cie = fde + 4 - delta
        assert cie == 0xca6ed8 and read(cie, 17).hex() == "1400000000000000017a5200017810011b"
        assert length >= 12 and (fde + 8 + rel, start + size) == (start, end)
        raw = read(start, size)
        ins = decode(start, raw)
        assert sum(i.size for i in ins.values()) == size
        print(f"FDE {fde:x} [{start:x},{end:x}) {len(ins)} instructions", sha256(raw).hexdigest())
        return ins

    caller = body(0xf71390, 0x534f7a0, 0x5350b9a)
    leaf = body(0xf7dfbc, 0x5434bb0, 0x5434c2f)
    for i in leaf.values():
        if i.mnemonic.startswith("j"):
            assert i.operands[0].imm in leaf
    calls = [a for a, i in caller.items() if i.mnemonic == "call" and i.op_str == "0x5434bb0"]
    assert calls == [0x534f9b1, 0x534fb6b, 0x534ff57, 0x5350475]

    def block(ins, start, end):
        while start < end:
            i = ins[start]
            print(f"{start:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
            start += i.size
        assert start == end

    block(caller, 0x534f7ac, 0x534f7e2)
    lea = caller[0x534f7d2]
    table = lea.address + lea.size + lea.disp
    assert table == 0x920b04
    cases = []
    for index in (18, 40, 79, 113):
        entry = read(table + index * 4, 4)
        site = table + unpack_from("<i", entry)[0]
        assert site + 6 in calls
        assert caller[site].op_str == "rdi, rsp" and caller[site+3].op_str == "rsi, r14"
        assert caller[site+15].op_str == "0x535048c"
        branch = caller[site + 15]
        store = caller[branch.address + branch.size]
        assert store.op_str.startswith("qword ptr [rbx], ")
        cases.append(f"{index}={store.operands[1].imm}")
        print(f"selector {index} entry {entry.hex()} -> {site:x}")
        block(caller, site, store.address + store.size + 5)
    assert len(set(c.split('=')[1] for c in cases)) == 4
    block(caller, 0x535048c, 0x53504a9)
    block(caller, 0x5350b42, 0x5350b52)
    block(leaf, 0x5434bb0, 0x5434c2f)

    def empty_pair(ins):
        assert ins[0x5434bb7].op_str == "0x5434bda"
        assert ins[0x5434bdc].op_str == "0x5434c1a"
        return [ins[a].op_str for a in (0x5434c1c, 0x5434c1f)] == [
            "byte ptr [rdi + 1], dl", "byte ptr [rdi + 2], sil"]

    assert empty_pair(leaf)
    bad = bytearray(read(0x5434bb0, 127))
    bad[0x5434c21 - 0x5434bb0] ^= 0x20
    changed = decode(0x5434bb0, bytes(bad))
    assert changed[0x5434c1f].op_str == "byte ptr [rdi + 2], dl"
    assert not empty_pair(changed)
    print("rejected mutated output +2 source SIL -> DL")

with TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp) / "libprefix.rlib"
    exe = Path(tmp) / "probe"
    rust = ["rustc", "+1.95.0", "--edition=2024", "-O"]
    run(rust + ["--crate-type=rlib", "--crate-name=prefix", source, "-o", lib], check=True)
    run(rust + [packet / "probe.rs", "--extern", f"prefix={lib}", "-o", exe], check=True)
    print("binary-derived selector=store", *cases, flush=True)
    run([exe, *cases], check=True)
