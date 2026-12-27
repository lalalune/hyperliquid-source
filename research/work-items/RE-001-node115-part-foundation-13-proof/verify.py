"""From repository root, Python 3, static ELF reads and source-only builds."""
from hashlib import sha256
from pathlib import Path
from struct import unpack, pack, unpack_from
from subprocess import check_output
from tempfile import TemporaryDirectory
import platform
import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

EXPECTED_OFFLINE_TXT_EXACT = ['RE-001 #3906 node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'Linux x86_64 3.12.3 capstone 5.0.7 pyelftools 0.32', 'rustc 1.95.0 (59807616e 2026-04-14)', 'FDE 0xfc326c [0x5a30130,0x5a305da) 1194 bytes 258 instructions 31 jumps 9b2e1d41364bbe9cb2cd815e9d1b2d85cb2b5b06aefdc21bf68ef55098f74bda', 'FDE 0xcbf1bc [0x162a290,0x162a42b) 411 bytes 112 instructions 2 jumps 4e6a48de01cb915adb84718584904b4aa3546e1507b109ac85851f7e2247d0f5', 'call -> 0x64e0fc0 R_X86_64_RELATIVE -> 0x162a290', '162a297 8b0f mov ecx, dword ptr [rdi]', '162a2f2 0f8426010000 je 0x162a41e', '162a2f8 8b0e mov ecx, dword ptr [rsi]', '162a345 0f84d3000000 je 0x162a41e', '162a34b 448b7704 mov r14d, dword ptr [rdi + 4]', '162a34f 8b4f08 mov ecx, dword ptr [rdi + 8]', '162a35c 8b7e04 mov edi, dword ptr [rsi + 4]', '162a35f 8b5608 mov edx, dword ptr [rsi + 8]', '162a3ab 4869d000ca9a3b imul rdx, rax, 0x3b9aca00', '162a3b2 4829d1 sub rcx, rdx', '162a3bf 4801c8 add rax, rcx', '162a3c4 81e200ca9a3b and edx, 0x3b9aca00', '162a3ca 4401fa add edx, r15d', '162a403 4869c980510100 imul rcx, rcx, 0x15180', '162a40a 4c01f1 add rcx, r14', '162a40d 4829f9 sub rcx, rdi', '162a410 4801c8 add rax, rcx', '162a41d c3 ret', '5a303af 660f2e5518 ucomisd xmm2, qword ptr [rbp + 0x18]', '5a303b4 0f8696000000 jbe 0x5a30450', '5a30446 807d2000 cmp byte ptr [rbp + 0x20], 0', '5a3044a 0f843b010000 je 0x5a3058b', '5a30450 418b4708 mov eax, dword ptr [r15 + 8]', '5a30454 89442410 mov dword ptr [rsp + 0x10], eax', '5a30458 498b07 mov rax, qword ptr [r15]', '5a3045b 4889442408 mov qword ptr [rsp + 8], rax', '5a30460 418b442460 mov eax, dword ptr [r12 + 0x60]', '5a30465 89442430 mov dword ptr [rsp + 0x30], eax', '5a30469 498b442458 mov rax, qword ptr [r12 + 0x58]', '5a3046e 4889442428 mov qword ptr [rsp + 0x28], rax', '5a30473 488d7c2408 lea rdi, [rsp + 8]', '5a30478 488d742428 lea rsi, [rsp + 0x28]', '5a3047d ff153d0bab00 call qword ptr [rip + 0xab0b3d]', '5a30483 4885c0 test rax, rax', '5a30486 0f98c1 sets cl', '5a30489 85d2 test edx, edx', '5a3048b 400f9fc6 setg sil', '5a3048f 4020ce and sil, cl', '5a30492 400fb6ce movzx ecx, sil', '5a30496 4801c8 add rax, rcx', '5a30499 8db2003665c4 lea esi, [rdx - 0x3b9aca00]', '5a3049f 84c9 test cl, cl', '5a304a1 0f44f2 cmove esi, edx', '5a304a4 0f57c0 xorps xmm0, xmm0', '5a304a7 f2480f2ac0 cvtsi2sd xmm0, rax', '5a304ac 0f57c9 xorps xmm1, xmm1', '5a304af f20f2ace cvtsi2sd xmm1, esi', '5a304b3 f20f5e0d9588a2fa divsd xmm1, qword ptr [rip - 0x55d776b]', '5a304bb f20f58c8 addsd xmm1, xmm0', '5a304bf 660f57c0 xorpd xmm0, xmm0', '5a304c3 f20f5fc8 maxsd xmm1, xmm0', '5a304c7 660f2e0d418ba2fa ucomisd xmm1, qword ptr [rip - 0x55d74bf]', '5a304cf 7404 je 0x5a304d5', '5a304d1 660f28c1 movapd xmm0, xmm1', '5a304d5 660f2e051b93a2fa ucomisd xmm0, qword ptr [rip - 0x55d6ce5]', '5a304dd 0f8785000000 ja 0x5a30568', '5a304e3 49c7461803000000 mov qword ptr [r14 + 0x18], 3', '5a304eb e9bc000000 jmp 0x5a305ac', '5a3057b 49c7461801000000 mov qword ptr [r14 + 0x18], 1', '5a30583 f2410f114620 movsd qword ptr [r14 + 0x20], xmm0', '5a3059e 49c7461802000000 mov qword ptr [r14 + 0x18], 2', '0x458d50 0000000065cdcd41 1000000000.0', '0x459010 000000000000f07f inf', '0x4597f8 0000000000806640 180.0', 'rejected JA -> JAE at 0x5a304dd below digest check', 'node115_time_producer b253ef5ee2ca2b0405eefcaa2a05310ee38ea8cf9efce829ac5dd7482d5f5be4', 'node115_packed_date_difference 15a2a4626d8dea5454d1b1990cad476b203ff63f2f1fdf1e06f804ece3365bd5', 'heartbeat_clock ca37c623412abb513603f302c5fbc7f51598d47caf750ac9dd67421edc294df1', '(180, 0, 0, 0) 180.0 4640537203540230144 3', '(180, 0, 0, 1) 179.999999999 4640537203540194960 3', '(180, 1, 0, 0) 180.000000001 4640537203540265328 1', '(1000000000, 123456789, 0, 0) 1000000000.1234568 4741671816367426927 1', '701 age bits + tags matched; 5 invalid-date precedence checks passed', 'differing predictions: >= cutoff 19 single total-nanos conversion 7']

def offline_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_TXT_EXACT else 'offline.txt'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_txt_exact_mismatch(open(_exact_dir / 'offline.txt').read().splitlines()):
    raise AssertionError('offline.txt exact mismatch')


if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node")
digest = sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-001 #3906 node115", digest)
print(platform.system(), platform.machine(), platform.python_version(),
      "capstone", cs.__version__, "pyelftools", elftools.__version__)
rust = ["rustc", "+1.95.0"]
print(check_output(rust + ["--version"], text=True).strip())
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, size):
    stream.seek(next(elf.address_offsets(va, size)))
    data = stream.read(size)
    assert len(data) == size
    return data


def decode(start, data):
    ins = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins


def body(fde, start, end, expected):
    # This CIE uses zR, encoding 0x1b (pcrel sdata4).
    length, back, offset, size = unpack("<IIiI", read(fde, 16))
    assert 12 <= length < 256 and fde + 4 - back == 0xca6ed8
    assert read(0xca6ed8, 17).hex() == "1400000000000000017a5200017810011b"
    assert fde + 8 + offset == start and start + size == end
    data = read(start, size)
    assert sha256(data).hexdigest() == expected
    ins = decode(start, data)
    edges = 0
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM
            assert i.operands[0].imm in ins
            if i.mnemonic != "jmp":
                assert i.address + i.size in ins
            edges += 1
    print(f"FDE {fde:#x} [{start:#x},{end:#x}) {size} bytes {len(ins)} instructions {edges} jumps", expected)
    return ins


def ref(i):
    op = i.operands[-1]
    assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + op.mem.disp


def check_cutoff(ins):
    branch = ins[0x5a304dd]
    assert branch.mnemonic == "ja" and branch.operands[0].imm == 0x5a30568
    assert ins[branch.address + branch.size].operands[1].imm == 3
    assert ins[0x5a3057b].operands[1].imm == 1


with node.open("rb") as stream:
    elf = ELFFile(stream)
    caller = body(0xfc326c, 0x5a30130, 0x5a305da,
                  "9b2e1d41364bbe9cb2cd815e9d1b2d85cb2b5b06aefdc21bf68ef55098f74bda")
    provider = body(0xcbf1bc, 0x162a290, 0x162a42b,
                    "4e6a48de01cb915adb84718584904b4aa3546e1507b109ac85851f7e2247d0f5")
    slot = ref(caller[0x5a3047d])
    assert slot == 0x64e0fc0 and caller[0x5a3047d].mnemonic == "call"
    rela = elf.get_section_by_name(".rela.dyn")
    records = rela.data()
    assert rela["sh_entsize"] == 24
    writers = [unpack_from("<QQq", records, i) for i in range(0, len(records), 24)
               if unpack_from("<Q", records, i)[0] == slot]
    assert writers == [(slot, 8, min(provider))]
    print(f"call -> {slot:#x} R_X86_64_RELATIVE -> {min(provider):#x}")
    for ins in (provider, caller):
        for a, i in ins.items():
            if (0x5a30446 <= a < 0x5a304ed or a in (
                    0x5a303af, 0x5a303b4, 0x5a3057b, 0x5a30583, 0x5a3059e,
                    0x162a297, 0x162a2f2, 0x162a2f8, 0x162a345, 0x162a34b,
                    0x162a34f, 0x162a35c, 0x162a35f, 0x162a3ab, 0x162a3b2,
                    0x162a3bf, 0x162a3c4, 0x162a3ca, 0x162a403, 0x162a40a,
                    0x162a40d, 0x162a410, 0x162a41d)):
                print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    values = []
    for a in (0x5a304b3, 0x5a304c7, 0x5a304d5):
        ptr = ref(caller[a])
        raw = read(ptr, 8)
        values.append(unpack("<d", raw)[0])
        print(hex(ptr), raw.hex(), values[-1])
    scale, infinity, limit = values
    assert values == [1e9, float("inf"), 180.]
    check_cutoff(caller)
    # Change only the actual short/near condition, retaining the destination.
    damaged = bytearray(read(min(caller), 1194))
    pos = 0x5a304de - min(caller)
    assert damaged[pos] == 0x87
    damaged[pos] = 0x83
    mutant = decode(min(caller), bytes(damaged))
    assert mutant[0x5a304dd].mnemonic == "jae"
    try:
        check_cutoff(mutant)
    except AssertionError:
        print("rejected JA -> JAE at 0x5a304dd below digest check")
    else:
        raise AssertionError("corrupt cutoff accepted")

# Independent oracle uses the original Unix readings, bypassing packed dates.
cases = []
for base in (0, 951782400, 1609459200, 4107542400, 8000000000000):
    for elapsed in (0, 1, 179, 180, 181, 86400):
        for n in (0, 1, 123456789, 999999999):
            for r in (0, 1, 999999999):
                cases.append((base + elapsed, n, base, r))
                cases.append((base, r, base + elapsed, n))
cases += [(1000000000, 123456789, 0, 0), (8000000000000, 123456789, 0, 0)]
# Cross midnight into leap day, March 1, a new year and non-leap March 2100.
for midnight in (951782400, 951868800, 1609459200, 4107542400):
    for n in (0, 1, 2):
        cases.append((midnight, n, midnight - 180, 1))
        cases.append((midnight - 180, 1, midnight, n))
cases = sorted(set(cases))
inputs = "".join("%d %d %d %d\n" % case for case in cases)
with TemporaryDirectory(dir="work") as tmp:
    out = Path(tmp)
    flags = rust + ["--edition=2024", "-O", "-C", "overflow-checks=yes", "-L", tmp]
    for name, src in [
        ("node115_time_producer", "src/node115-time-producer/src/lib.rs"),
        ("node115_packed_date_difference", "src/node115-packed-date-difference/src/lib.rs"),
        ("heartbeat_clock", "src/node115-time-producer/heartbeat_clock.rs"),
    ]:
        print(name, sha256(Path(src).read_bytes()).hexdigest())
        lib = out / f"lib{name}.rlib"
        check_output(flags + ["--crate-name", name, "--crate-type=rlib", src, "-o", lib])
        flags += ["--extern", f"{name}={lib}"]
    exe = out / "probe"
    check_output(flags + [packet / "probe.rs", "-o", exe])
    rows = check_output([exe], input=inputs, text=True).splitlines()

inclusive = rounded = 0
for case, actual in zip(cases, rows, strict=True):
    s, n, t, r = case
    diff = (s - t) * int(scale) + n - r
    whole, rem = divmod(max(diff, 0), int(scale))
    age = float(whole) + rem / scale
    bits = unpack("<Q", pack("<d", age))[0]
    tag = 1 if age > limit else 3
    assert actual == f"{bits} {tag}", (case, actual, bits, tag)
    inclusive += age == limit
    rounded += float(max(diff, 0)) / scale != age
    if case in [(180, 0, 0, 1), (180, 0, 0, 0), (180, 1, 0, 0),
                (1000000000, 123456789, 0, 0)]:
        print(case, age, actual)
assert inclusive and rounded
print(len(rows), "age bits + tags matched; 5 invalid-date precedence checks passed")
print("differing predictions: >= cutoff", inclusive, "single total-nanos conversion", rounded)
