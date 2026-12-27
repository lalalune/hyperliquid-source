"""RE-001 #3906. Static #115 caller plus offline source-only comparisons."""
import hashlib
import itertools
import math
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
from capstone.x86 import X86_OP_MEM, X86_REG_RIP

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #3906 Linux AMD64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', 'FDE 0xcb7be0 CIE 0xca6ed8 0x15642f0 0x1564395 851721a1a22dfc23b84b64ee7651531dbc67aac790529caf202dde6b5c6215af', '15642f0 4156               push r14', '15642f2 53                 push rbx', '15642f3 4883ec38           sub rsp, 0x38', '15642f7 89f3               mov ebx, esi', '15642f9 4989fe             mov r14, rdi', '15642fc bf01000000         mov edi, 1', '1564301 e8daff7104         call 0x5c842e0', '1564306 48890424           mov qword ptr [rsp], rax', '156430a 89542408           mov dword ptr [rsp + 8], edx', '156430e 4c89742410         mov qword ptr [rsp + 0x10], r14', '1564313 895c2418           mov dword ptr [rsp + 0x18], ebx', '1564317 488d7c2420         lea rdi, [rsp + 0x20]', '156431c 4889e6             mov rsi, rsp', '156431f 488d542410         lea rdx, [rsp + 0x10]', '1564324 e8e7fe7104         call 0x5c84210', '1564329 807c242000         cmp byte ptr [rsp + 0x20], 0', '156432e 0f57c0             xorps xmm0, xmm0', '1564331 660f57c9           xorpd xmm1, xmm1', '1564335 7412               je 0x1564349', '1564337 660f2e0dd14ceffe   ucomisd xmm1, qword ptr [rip - 0x110b32f]', '  -> 459010 000000000000f07f', '156433f 7548               jne 0x1564389', '1564341 4883c438           add rsp, 0x38', '1564345 5b                 pop rbx', '1564346 415e               pop r14', '1564348 c3                 ret', '1564349 f20f10542428       movsd xmm2, qword ptr [rsp + 0x28]', '156434f 0f57c9             xorps xmm1, xmm1', '1564352 f20f2a4c2430       cvtsi2sd xmm1, dword ptr [rsp + 0x30]', '1564358 0f1415b1ceeefe     unpcklps xmm2, xmmword ptr [rip - 0x111314f]', '  -> 451210 00003043000030450000000000000000', '156435f 660f5c1509beeefe   subpd xmm2, xmmword ptr [rip - 0x11141f7]', '  -> 450170 00000000000030430000000000003045', '1564367 660f28da           movapd xmm3, xmm2', '156436b 660f15da           unpckhpd xmm3, xmm2', '156436f f20f58da           addsd xmm3, xmm2', '1564373 f20f5e0dd549effe   divsd xmm1, qword ptr [rip - 0x110b62b]', '  -> 458d50 0000000065cdcd41', '156437b f20f58cb           addsd xmm1, xmm3', '156437f 660f2e0d894ceffe   ucomisd xmm1, qword ptr [rip - 0x110b377]', '  -> 459010 000000000000f07f', '1564387 74b8               je 0x1564341', '1564389 660f28c1           movapd xmm0, xmm1', '156438d 4883c438           add rsp, 0x38', '1564391 5b                 pop rbx', '1564392 415e               pop r14', '1564394 c3                 ret', 'FDE 0xfe1950 CIE 0xca6ed8 0x5c84210 0x5c842d6 f9d8d8a41505bf8c9552d4a34ac4e190a6d0665c245595be11f2848e1a333a4a', '5c84210 55                 push rbp', '5c84211 4889e5             mov rbp, rsp', '5c84214 53                 push rbx', '5c84215 4883ec18           sub rsp, 0x18', '5c84219 4889f0             mov rax, rsi', '5c8421c 4889fb             mov rbx, rdi', '5c8421f 488b36             mov rsi, qword ptr [rsi]', '5c84222 488b0a             mov rcx, qword ptr [rdx]', '5c84225 448b4008           mov r8d, dword ptr [rax + 8]', '5c84229 8b7a08             mov edi, dword ptr [rdx + 8]', '5c8422c 4531c9             xor r9d, r9d', '5c8422f 4139f8             cmp r8d, edi', '5c84232 410f93c1           setae r9b', '5c84236 4531d2             xor r10d, r10d', '5c84239 4839ce             cmp rsi, rcx', '5c8423c 410f9dc2           setge r10b', '5c84240 450f44d1           cmove r10d, r9d', '5c84244 4584d2             test r10b, r10b', '5c84247 744a               je 0x5c84293', '5c84249 418d8000ca9a3b     lea eax, [r8 + 0x3b9aca00]', '5c84250 4889ca             mov rdx, rcx', '5c84253 48f7da             neg rdx', '5c84256 4139f8             cmp r8d, edi', '5c84259 48f7d1             not rcx', '5c8425c 410f43c0           cmovae eax, r8d', '5c84260 480f43ca           cmovae rcx, rdx', '5c84264 4801f1             add rcx, rsi', '5c84267 29f8               sub eax, edi', '5c84269 3d00ca9a3b         cmp eax, 0x3b9aca00', '5c8426e 720e               jb 0x5c8427e', '5c84270 4883f9ff           cmp rcx, -1', '5c84274 7447               je 0x5c842bd', '5c84276 48ffc1             inc rcx', '5c84279 05003665c4         add eax, 0xc4653600', '5c8427e 48894b08           mov qword ptr [rbx + 8], rcx', '5c84282 894310             mov dword ptr [rbx + 0x10], eax', '5c84285 48c70300000000     mov qword ptr [rbx], 0', '5c8428c 4883c418           add rsp, 0x18', '5c84290 5b                 pop rbx', '5c84291 5d                 pop rbp', '5c84292 c3                 ret', '5c84293 488d7de0           lea rdi, [rbp - 0x20]', '5c84297 4889d6             mov rsi, rdx', '5c8429a 4889c2             mov rdx, rax', '5c8429d e86effffff         call 0x5c84210', '5c842a2 8b45f0             mov eax, dword ptr [rbp - 0x10]', '5c842a5 894310             mov dword ptr [rbx + 0x10], eax', '5c842a8 0f2845e0           movaps xmm0, xmmword ptr [rbp - 0x20]', '5c842ac 0f5705edf77cfa     xorps xmm0, xmmword ptr [rip - 0x5830813]', '  -> 453aa0 01000000000000000000000000000000', '5c842b3 0f1103             movups xmmword ptr [rbx], xmm0', '5c842b6 4883c418           add rsp, 0x18', '5c842ba 5b                 pop rbx', '5c842bb 5d                 pop rbp', '5c842bc c3                 ret', '5c842bd 488d3dae4fccfa     lea rdi, [rip - 0x533b052]', '5c842c4 488d158def8300     lea rdx, [rip + 0x83ef8d]', '5c842cb be19000000         mov esi, 0x19', '5c842d0 ff159ab48500       call qword ptr [rip + 0x85b49a]', 'FDE 0x13cc9e0 CIE 0x103d604 0x5c842e0 0x5c843a9 3efe331bdc612bff27ad3c487fbff92d57a2e097820c38f87506703794918f30', 'rustc 1.95.0 (59807616e 2026-04-14) lib 130be87b12852b2f76fc73051875d29a237ddcc075ff0788f0270caac4b8069a', 'elapsed 03c91020a241bfd121ac4ba8d712436efbd3b2ad66a22da29bfae0c12b3ad2ad', 'opt 0 bit-exact cases 5184 output 80b9229e3c91f4d04eb6a1942192d95dea8a2bf81cba73b9ae21395f13510d94', 'opt 3 bit-exact cases 5184 output 80b9229e3c91f4d04eb6a1942192d95dea8a2bf81cba73b9ae21395f13510d94', '(0, 0, -1, 999999999) 3e112e0be826d695', '(0, 0, 0, 1) 0000000000000000', '(9007199254740993, 999999999, 0, 0) 4340000000000000', '(9223372036854775807, 999999999, -9223372036854775808, 0) 43f0000000000000', 'rejected 0x1564373 0000000065cdcc41 mismatches 802', 'rejected 0x1564358 00003043010030450000000000000000 mismatches 5184']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CALLER = 0x15642f0
SUB = 0x5c84210
NOW = 0x5c842e0
SRC = ROOT / "src/node115-timespec-difference/src/lib.rs"


def need(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inspect(data):
    need(digest(data) == SHA, "wrong node")
    print("RE-001 #3906 Linux AMD64 #115", SHA, "capstone", cs.__version__)
    secs = sections(data)
    _, frames = eh_frame_records(data, secs)

    def read(va, size):
        s, = [s for s in secs if s["type"] != 8 and
              s["address"] <= va and va + size <= s["address"] + s["size"]]
        offset = s["offset"] + va - s["address"]
        return data[offset:offset + size]

    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    refs = {}
    for start, size in [(CALLER, 165), (SUB, 198), (NOW, 201)]:
        frame, = [f for f in frames if f["start"] < start + size and start < f["end"]]
        need((frame["start"], frame["end"]) == (start, start + size), "FDE")
        body = read(start, size)
        print("FDE", hex(frame["fde"]), "CIE", hex(frame["cie"]),
              hex(start), hex(start + size), digest(body))
        if start == NOW:
            continue
        ins = {i.address: i for i in md.disasm(body, start)}
        need(b"".join(bytes(i.bytes) for i in ins.values()) == body, "decode")
        todo = [start]
        seen = set()
        while todo:
            pc = todo.pop()
            if pc in seen:
                continue
            seen.add(pc)
            i = ins[pc]
            if i.group(cs.CS_GRP_JUMP):
                todo.append(i.operands[0].imm)
            # The subtraction overflow block ends in an indirect call.
            if i.mnemonic != "ret" and pc != 0x5c842d0:
                todo.append(pc + i.size)
        need(seen == set(ins), "unreached instruction")
        for pc, i in ins.items():
            print(f"{pc:x} {bytes(i.bytes).hex():18} {i.mnemonic} {i.op_str}".rstrip())
            for op in i.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    va = pc + i.size + op.mem.disp
                    if start == CALLER or pc == 0x5c842ac:
                        refs[pc] = read(va, op.size)
                        print(f"  -> {va:x} {refs[pc].hex()}")
        if start == CALLER:
            calls = {pc: i.operands[0].imm for pc, i in ins.items() if i.mnemonic == "call"}
            need(calls == {0x1564301: NOW, 0x1564324: SUB}, "caller xrefs")
            need(ins[0x1564335].operands[0].imm == 0x1564349, "tag branch")
        else:
            need(ins[0x5c8429d].operands[0].imm == SUB, "swap recursion")
            need(ins[0x5c842d0].mnemonic == "call", "terminal call")
    need(int.from_bytes(refs[0x5c842ac], "little") == 1, "direction mask")
    return refs


def double(raw):
    return struct.unpack("<d", raw)[0]


def expected(row, refs):
    a, n, b, m = row
    delta = (a - b) * 10**9 + n - m
    seconds, ns = divmod(max(0, delta), 10**9)
    # UNPCKLPS interleaves low/high u32 halves with two exponent dwords.
    exponents = refs[0x1564358]
    biases = refs[0x156435f]
    words = seconds.to_bytes(8, "little")
    lanes = [double(words[j:j+4] + exponents[j:j+4]) - double(biases[2*j:2*j+8])
             for j in (0, 4)]
    result = ns / double(refs[0x1564373]) + (lanes[1] + lanes[0])
    return struct.pack(">d", result).hex()


def compare(refs):
    need(double(refs[0x1564337]) == double(refs[0x156437f]) == math.inf, "guard")
    stamps = list(itertools.product(
        [-(1 << 63), -(1 << 53), -1, 0, 1, (1 << 32) - 1, 1 << 32,
         (1 << 53) - 1, 1 << 53, (1 << 53) + 1, (1 << 53) + 3, (1 << 63) - 1],
        [0, 1, 499999999, 500000000, 500000001, 999999999]))
    rows = [a + b for a in stamps for b in stamps]
    inputs = "".join(" ".join(map(str, row)) + "\n" for row in rows).encode()
    bits = [expected(row, refs) for row in rows]
    rust = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rust + ["-V"]).decode().strip(), "lib", digest(SRC.read_bytes()))
    print("elapsed", digest(SRC.with_name("elapsed.rs").read_bytes()))
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        lib = Path(tmp) / "libelapsed.rlib"
        probe = Path(tmp) / "probe"
        for opt in ("0", "3"):
            cmd = rust + ["--edition=2024", "-C", "opt-level=" + opt]
            subprocess.run(cmd + ["--crate-type=rlib", "--crate-name=node115_timespec_difference",
                                  SRC, "-o", lib], check=True)
            subprocess.run(cmd + [PACKET / "probe.rs", "--extern",
                                  f"node115_timespec_difference={lib}", "-o", probe], check=True)
            raw = subprocess.check_output([probe], input=inputs)
            actual = raw.decode().splitlines()
            need(actual == bits, "caller discrepancy")
            print("opt", opt, "bit-exact cases", len(bits), "output", digest(raw))
    for row in [(0, 0, -1, 999999999), (0, 0, 0, 1), (2**53+1, 999999999, 0, 0),
                (2**63-1, 999999999, -2**63, 0)]:
        print(row, actual[rows.index(row)])
    # Corrupt a copy of each actual operand after authentication. Compare
    # again to the same compiled outputs without an identity check shortcut.
    for pc, byte in [(0x1564373, 6), (0x1564358, 4)]:
        damaged = bytearray(refs[pc])
        damaged[byte] ^= 1
        changed = refs.copy()
        changed[pc] = bytes(damaged)
        count = sum(expected(row, changed) != got for row, got in zip(rows, actual))
        need(count > 0, "undetected damaged operand")
        print("rejected", hex(pc), damaged.hex(), "mismatches", count)


if __name__ == "__main__":
    (ROOT / "work").mkdir(exist_ok=True)
    compare(inspect((ROOT / "artifacts/node/115/hl-node").read_bytes()))
