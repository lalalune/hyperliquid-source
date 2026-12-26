"""Run from the checkout root. Only the independent Rust probe is executed."""
import hashlib
import io
import subprocess
import tempfile
from pathlib import Path
from struct import unpack_from

import capstone
import elftools
from elftools.elf.elffile import ELFFile

EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #3906 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7 elftools 0.32', 'FDE 0xd78350 [0x29fc880,0x29fc8b1) 14 instructions 9b53b28d56b050e0fb3b421ec6eadfe83deb4d37b53dad0b4c3b0328190dcce4', '29fc880 488b02             mov rax, qword ptr [rdx]', '29fc883 480106             add qword ptr [rsi], rax', '29fc886 488b4208           mov rax, qword ptr [rdx + 8]', '29fc88a 48114608           adc qword ptr [rsi + 8], rax', '29fc88e 488b4210           mov rax, qword ptr [rdx + 0x10]', '29fc892 48114610           adc qword ptr [rsi + 0x10], rax', '29fc896 488b4218           mov rax, qword ptr [rdx + 0x18]', '29fc89a 48114618           adc qword ptr [rsi + 0x18], rax', '29fc89e 0f1006             movups xmm0, xmmword ptr [rsi]', '29fc8a1 0f1107             movups xmmword ptr [rdi], xmm0', '29fc8a4 0f104610           movups xmm0, xmmword ptr [rsi + 0x10]', '29fc8a8 0f114710           movups xmmword ptr [rdi + 0x10], xmm0', '29fc8ac 0f924720           setb byte ptr [rdi + 0x20]', '29fc8b0 c3                 ret', 'FDE 0xf3b5c0 [0x4fb12f0,0x4fb1321) 14 instructions 9b53b28d56b050e0fb3b421ec6eadfe83deb4d37b53dad0b4c3b0328190dcce4', 'FDE 0x116b584 [0x2a1dd50,0x2a1eb71) 674 instructions c28221aae4aac2ba624634695d1bff00fad4709cfddd64a16e8ce99b71611112', 'call 0x2a1e7b7 -> 0x29fc880 fall 0x2a1e82d taken 0x2a1e85b', '488d8424b0010000488d9424f0010000488b8c24a0010000480b8c24a8010000480f45d0488dbc24b0000000488db42430010000e8c4e0fdff80bc24d00000000048c7c0ffffffff48c7c6ffffffff48c7c1ffffffff48c7c2ffffffff7520488b9424b0000000488b8c24b8000000488bb424c0000000488b8424c8000000488bbc241004000048399424080400004819cf488bbc24180400004819f7488bbc24200400004819c7732e', '2a1e783 488d8424b0010000   lea rax, [rsp + 0x1b0]', '2a1e78b 488d9424f0010000   lea rdx, [rsp + 0x1f0]', '2a1e793 488b8c24a0010000   mov rcx, qword ptr [rsp + 0x1a0]', '2a1e79b 480b8c24a8010000   or rcx, qword ptr [rsp + 0x1a8]', '2a1e7a3 480f45d0           cmovne rdx, rax', '2a1e7a7 488dbc24b0000000   lea rdi, [rsp + 0xb0]', '2a1e7af 488db42430010000   lea rsi, [rsp + 0x130]', '2a1e7b7 e8c4e0fdff         call 0x29fc880', '2a1e7bc 80bc24d000000000   cmp byte ptr [rsp + 0xd0], 0', '2a1e7c4 48c7c0ffffffff     mov rax, 0xffffffffffffffff', '2a1e7cb 48c7c6ffffffff     mov rsi, 0xffffffffffffffff', '2a1e7d2 48c7c1ffffffff     mov rcx, 0xffffffffffffffff', '2a1e7d9 48c7c2ffffffff     mov rdx, 0xffffffffffffffff', '2a1e7e0 7520               jne 0x2a1e802', '2a1e7e2 488b9424b0000000   mov rdx, qword ptr [rsp + 0xb0]', '2a1e7ea 488b8c24b8000000   mov rcx, qword ptr [rsp + 0xb8]', '2a1e7f2 488bb424c0000000   mov rsi, qword ptr [rsp + 0xc0]', '2a1e7fa 488b8424c8000000   mov rax, qword ptr [rsp + 0xc8]', '2a1e802 488bbc2410040000   mov rdi, qword ptr [rsp + 0x410]', '2a1e80a 4839942408040000   cmp qword ptr [rsp + 0x408], rdx', '2a1e812 4819cf             sbb rdi, rcx', '2a1e815 488bbc2418040000   mov rdi, qword ptr [rsp + 0x418]', '2a1e81d 4819f7             sbb rdi, rsi', '2a1e820 488bbc2420040000   mov rdi, qword ptr [rsp + 0x420]', '2a1e828 4819c7             sbb rdi, rax', '2a1e82b 732e               jae 0x2a1e85b', 'rejected 0x2a1e82b jb expected jae 0x2a1e85b', 'FDE 0x1313640 [0x4fb7b60,0x4fb8981) 674 instructions 574f682abe8e5efd9e28e0a20c5cef524c46ef612615fee939d1be5e12d52fa3', 'call 0x4fb85c7 -> 0x4fb12f0 fall 0x4fb863d taken 0x4fb866b', '488d8424b0010000488d9424f0010000488b8c24a0010000480b8c24a8010000480f45d0488dbc24b0000000488db42430010000e8248dffff80bc24d00000000048c7c0ffffffff48c7c6ffffffff48c7c1ffffffff48c7c2ffffffff7520488b9424b0000000488b8c24b8000000488bb424c0000000488b8424c8000000488bbc241004000048399424080400004819cf488bbc24180400004819f7488bbc24200400004819c7732e', 'rejected 0x4fb863b jb expected jae 0x4fb866b', 'FDE 0x13136f4 [0x4fb8990,0x4fb97b1) 674 instructions d9af18f301162afb5d3eb2a3bc7d20aaccacbc68e92d4230c55510ee84962e74', 'call 0x4fb93f7 -> 0x4fb12f0 fall 0x4fb946d taken 0x4fb949b', '488d8424b0010000488d9424f0010000488b8c24a0010000480b8c24a8010000480f45d0488dbc24b0000000488db42430010000e8f47effff80bc24d00000000048c7c0ffffffff48c7c6ffffffff48c7c1ffffffff48c7c2ffffffff7520488b9424b0000000488b8c24b8000000488bb424c0000000488b8424c8000000488bbc241004000048399424080400004819cf488bbc24180400004819f7488bbc24200400004819c7732e', 'rejected 0x4fb946b jb expected jae 0x4fb949b', 'selected_sum.rs b7525c4dfe8e709ddae6279fb8a0b64cce875d016932ead76f3aba69ea881344', 'rustc 1.95.0 (59807616e 2026-04-14) lib.rs a72f753b40d62845fd19deb77360ad55bb7e3fd76ba4e48c5b8671b8e27aeded', '6010 Rust decision + scratch matches, taken 3114 output sha256 7d08b2cf4e9b09a72226b0d364ae2efa7f8f0b9dcd7e7e6f0825f1e4d6ee115c']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


PACKET = Path(__file__).resolve().parent
SOURCE = Path("src/node115-limb-add-family/lib.rs")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LEAF = "9b53b28d56b050e0fb3b421ec6eadfe83deb4d37b53dad0b4c3b0328190dcce4"
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def body(elf, start, size, fde, cie):
    # Both CIEs end their augmentation data in DW_EH_PE_pcrel | sdata4.
    frame = elf.get_section_by_name(".eh_frame")
    offset = fde - frame["sh_addr"]
    data = frame.data()
    length, back, delta, span = unpack_from("<IIiI", data, offset)
    require(12 <= length <= len(data) - offset - 4 and fde + 4 - back == cie, "FDE")
    ci = cie - frame["sh_addr"]
    prefix = {0x103d604: "1c00000000000000017a504c5200017810079b11244b051b1b",
              0xca6ed8: "1400000000000000017a5200017810011b"}[cie]
    require(data[ci:ci + len(prefix)//2].hex() == prefix, "CIE encoding")
    require((fde + 8 + delta, span) == (start, size), "FDE range")
    section = elf.get_section_by_name(".text")
    pos = start - section["sh_addr"]
    require(0 <= pos <= section["sh_size"] - size and section["sh_flags"] & 4, "text")
    elf.stream.seek(section["sh_offset"] + pos)
    raw = elf.stream.read(size)
    ins = list(MD.disasm(raw, start))
    require(ins[-1].address + ins[-1].size == start + size, "decode extent")
    print(f"FDE {fde:#x} [{start:#x},{start+size:#x}) {len(ins)} instructions {sha(raw)}")
    return raw, ins


def decision(raw, start, leaf):
    # Enforce every decoded operand, including the call and both branch targets.
    expected = f"""lea rax, [rsp + 0x1b0]
lea rdx, [rsp + 0x1f0]
mov rcx, qword ptr [rsp + 0x1a0]
or rcx, qword ptr [rsp + 0x1a8]
cmovne rdx, rax
lea rdi, [rsp + 0xb0]
lea rsi, [rsp + 0x130]
call {leaf:#x}
cmp byte ptr [rsp + 0xd0], 0
mov rax, 0xffffffffffffffff
mov rsi, 0xffffffffffffffff
mov rcx, 0xffffffffffffffff
mov rdx, 0xffffffffffffffff
jne {start+0x7f:#x}
mov rdx, qword ptr [rsp + 0xb0]
mov rcx, qword ptr [rsp + 0xb8]
mov rsi, qword ptr [rsp + 0xc0]
mov rax, qword ptr [rsp + 0xc8]
mov rdi, qword ptr [rsp + 0x410]
cmp qword ptr [rsp + 0x408], rdx
sbb rdi, rcx
mov rdi, qword ptr [rsp + 0x418]
sbb rdi, rsi
mov rdi, qword ptr [rsp + 0x420]
sbb rdi, rax
jae {start+0xd8:#x}""".splitlines()
    decoded = list(MD.disasm(raw, start))
    require(sum(i.size for i in decoded) == 170 and len(decoded) == len(expected), "length")
    for i, want in zip(decoded, expected):
        require(f"{i.mnemonic} {i.op_str}" == want, f"{i.address:#x} {i.mnemonic} expected {want}")
    return decoded


def dump(ins):
    for i in ins:
        print(f"{i.address:x} {i.bytes.hex():18} {i.mnemonic} {i.op_str}".rstrip())


def inspect():
    binary = Path("artifacts/node/115/hl-node").read_bytes()
    require(sha(binary) == DIGEST, "target")
    print("RE-001 #3906 node #115", DIGEST, "capstone", capstone.__version__, "elftools", elftools.__version__)
    elf = ELFFile(io.BytesIO(binary))
    for leaf, fde in [(0x29fc880, 0xd78350), (0x4fb12f0, 0xf3b5c0)]:
        raw, ins = body(elf, leaf, 49, fde, 0xca6ed8)
        require(sha(raw) == LEAF and ins[-1].mnemonic == "ret", "carry leaf")
        if leaf == 0x29fc880:
            dump(ins)
    for base, fde, leaf in [(0x2a1dd50, 0x116b584, 0x29fc880),
                            (0x4fb7b60, 0x1313640, 0x4fb12f0),
                            (0x4fb8990, 0x13136f4, 0x4fb12f0)]:
        raw, ins = body(elf, base, 3617, fde, 0x103d604)
        start = base + 0xa33
        by_va = {i.address: i for i in ins}
        window = raw[0xa33:0xadd]
        seq = decision(window, start, leaf)
        require(all(i.address in by_va for i in seq), "instruction boundary")
        require(by_va[start-5].mnemonic == "call", "entry after call")
        require({start+0xaa, start+0xd8} <= by_va.keys(), "successor")
        print(f"call {seq[7].address:#x} -> {leaf:#x} fall {start+0xaa:#x} taken {start+0xd8:#x}")
        print(window.hex())
        if base == 0x2a1dd50:
            dump(seq)
        # Corrupt a real branch after authentication, keeping both successors intact.
        mutant = bytearray(window)
        mutant[-2] ^= 1
        try:
            decision(bytes(mutant), start, leaf)
        except ValueError as err:
            require("jb expected jae" in str(err), "wrong rejection")
            print("rejected", err)
        else:
            raise ValueError("inverted comparison accepted")


def limbs(x):
    return [(x >> shift) & ((1 << 64) - 1) for shift in range(0, 256, 64)]


def compare():
    maximum = (1 << 256) - 1
    edges = [0, 1, maximum - 1, maximum]
    for bit in (63, 64, 127, 128, 191, 192, 255):
        edges.extend([(1 << bit) - 1, 1 << bit])
    cases, expected = [], []
    for x in edges:
        for y in edges:
            for selector in (0, 1, 1 << 127, (1 << 128) - 1):
                z = maximum - y
                total = x + (y if selector else z)
                limit = min(maximum, total)
                for candidate in sorted({0, maximum, total & maximum, limit,
                                         max(0, limit - 1), min(maximum, limit + 1)}):
                    row = limbs(x) + limbs(y) + limbs(z) + limbs(candidate) + limbs(selector)[:2]
                    cases.append(" ".join(map(str, row)))
                    expected.append(" ".join(map(str, [int(candidate >= limit)] + limbs(total))))
    rust = ["rustc", "+1.95.0"]
    print("selected_sum.rs", sha(SOURCE.with_name("selected_sum.rs").read_bytes()))
    print(subprocess.check_output(rust + ["-V"], text=True).strip(), "lib.rs", sha(SOURCE.read_bytes()))
    flags = ["--edition=2021", "-O", "-C", "overflow-checks=yes"]
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        lib = Path(tmp) / "libnode115_limb_add_family.rlib"
        exe = Path(tmp) / "probe"
        subprocess.run(rust + flags + ["--crate-name=node115_limb_add_family", "--crate-type=rlib",
                                       SOURCE, "-o", lib], check=True)
        subprocess.run(rust + flags + [PACKET / "probe.rs", "--extern",
                                       f"node115_limb_add_family={lib}", "-o", exe], check=True)
        result = subprocess.check_output([exe], input="\n".join(cases)+"\n", text=True)
    for row, want, got in zip(cases, expected, result.splitlines(), strict=True):
        require(want == got, f"{row}: {want} != {got}")
    print(len(cases), "Rust decision + scratch matches, taken", sum(v.startswith("1 ") for v in expected),
          "output sha256", sha(result.encode()))


if __name__ == "__main__":
    inspect()
    compare()
