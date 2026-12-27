"""Static node #115 comparison. Run at the repository root."""
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

EXPECTED_OFFLINE_TXT_EXACT = ['node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7 pyelftools 0.32', 'FDE 0x108281c CIE 0x103d604 [0x17985c0,0x1798ad5) 1301 bytes bf8325e0129032482c81212bdfd6da4be4850c5a521a170e5510a10919fccea9', 'FDE 0xcd0138 CIE 0xca6ed8 [0x179b360,0x179b3b5) 85 bytes 90c7bd6c996890a0c04b23ee47ff7aa6bdb911997e320fdb6989e741a090abca', "table 0x486238 d7233101de27310194253101de2731010125310116263101 ['0x179860f', '0x1798a16', '0x17987cc', '0x1798a16', '0x1798739', '0x179884e']", 'control substituted length-six destination: length seven routed away from name checks', '17985ce 4989d7 mov r15, rdx', '17985d1 4889f3 mov rbx, rsi', '17985d4 4989fe mov r14, rdi', '17985d7 488b5610 mov rdx, qword ptr [rsi + 0x10]', '17985db 4885d2 test rdx, rdx', '17985de 0f84a1000000 je 0x1798685', '17985e4 488b7308 mov rsi, qword ptr [rbx + 8]', '17985e8 803e3a cmp byte ptr [rsi], 0x3a', '17985eb 0f859a000000 jne 0x179868b', '17985f1 4883c2fb add rdx, -5', '17985f5 4883fa05 cmp rdx, 5', '17985f9 0f8717040000 ja 0x1798a16', '17985ff 488d0532dccefe lea rax, [rip - 0x13123ce]', '1798606 48630c90 movsxd rcx, dword ptr [rax + rdx*4]', '179860a 4801c1 add rcx, rax', '179860d ffe1 jmp rcx', '17987cc 0fb64601 movzx eax, byte ptr [rsi + 1]', '17987d0 83f873 cmp eax, 0x73', '17987d3 0f8493010000 je 0x179896c', '17987d9 83f86d cmp eax, 0x6d', '17987dc 0f8534020000 jne 0x1798a16', '17987e2 807e0265 cmp byte ptr [rsi + 2], 0x65', '17987e6 0f852a020000 jne 0x1798a16', '17987ec 807e0374 cmp byte ptr [rsi + 3], 0x74', '17987f0 0f8520020000 jne 0x1798a16', '17987f6 807e0468 cmp byte ptr [rsi + 4], 0x68', '17987fa 0f8516020000 jne 0x1798a16', '1798800 807e056f cmp byte ptr [rsi + 5], 0x6f', '1798804 0f850c020000 jne 0x1798a16', '179880a 807e0664 cmp byte ptr [rsi + 6], 0x64', '179880e 0f8502020000 jne 0x1798a16', '179896c 0fb64602 movzx eax, byte ptr [rsi + 2]', '1798970 83f863 cmp eax, 0x63', '1798973 744a je 0x17989bf', '1798975 83f874 cmp eax, 0x74', '1798978 0f8598000000 jne 0x1798a16', '179897e 807e0361 cmp byte ptr [rsi + 3], 0x61', '1798982 0f858e000000 jne 0x1798a16', '1798988 807e0474 cmp byte ptr [rsi + 4], 0x74', '179898c 0f8584000000 jne 0x1798a16', '1798992 807e0575 cmp byte ptr [rsi + 5], 0x75', '1798996 757e jne 0x1798a16', '1798998 807e0673 cmp byte ptr [rsi + 6], 0x73', '179899c 7578 jne 0x1798a16', '179899e 498b7f08 mov rdi, qword ptr [r15 + 8]', '17989a2 498b7710 mov rsi, qword ptr [r15 + 0x10]', '17989a6 e8b5290000 call 0x179b360', '17989ab 6685c0 test ax, ax', '17989ae 0f84e9fcffff je 0x179869d', '17989b4 66418906 mov word ptr [r14], ax', '17989b8 41c6464007 mov byte ptr [r14 + 0x40], 7', '17989bd eb60 jmp 0x1798a1f', '17989bf 807e0368 cmp byte ptr [rsi + 3], 0x68', '17989c3 7551 jne 0x1798a16', '17989c5 807e0465 cmp byte ptr [rsi + 4], 0x65', '17989c9 754b jne 0x1798a16', '17989cb 807e056d cmp byte ptr [rsi + 5], 0x6d', '17989cf 7545 jne 0x1798a16', '17989d1 807e0665 cmp byte ptr [rsi + 6], 0x65', '17989d5 753f jne 0x1798a16', '179869d 41c60607 mov byte ptr [r14], 7', '17986a1 41c6464008 mov byte ptr [r14 + 0x40], 8', '17986a6 498b07 mov rax, qword ptr [r15]', '17986a9 498b7708 mov rsi, qword ptr [r15 + 8]', '17986ad 498b5710 mov rdx, qword ptr [r15 + 0x10]', '17986b1 4983c718 add r15, 0x18', '17986b5 4c89ff mov rdi, r15', '17986b8 ff5020 call qword ptr [rax + 0x20]', '17986bb e974030000 jmp 0x1798a34', '1798a16 41c60609 mov byte ptr [r14], 9', '1798a1a 41c6464008 mov byte ptr [r14 + 0x40], 8', '1798a1f 498b07 mov rax, qword ptr [r15]', '1798a22 498b7708 mov rsi, qword ptr [r15 + 8]', '1798a26 498b5710 mov rdx, qword ptr [r15 + 0x10]', '1798a2a 4983c718 add r15, 0x18', '1798a2e 4c89ff mov rdi, r15', '1798a31 ff5020 call qword ptr [rax + 0x20]', '1798a34 488d7b18 lea rdi, [rbx + 0x18]', '1798a38 488b03 mov rax, qword ptr [rbx]', '1798a3b 488b7308 mov rsi, qword ptr [rbx + 8]', '1798a3f 488b5310 mov rdx, qword ptr [rbx + 0x10]', '1798a43 ff5020 call qword ptr [rax + 0x20]', '1798a46 4c89f0 mov rax, r14', '1798a49 4883c448 add rsp, 0x48', '1798a4d 5b pop rbx', '1798a4e 415c pop r12', '1798a50 415d pop r13', '1798a52 415e pop r14', '1798a54 415f pop r15', '1798a56 5d pop rbp', '1798a57 c3 ret', '179b360 4883fe03 cmp rsi, 3', '179b364 7530 jne 0x179b396', '179b366 0fb60f movzx ecx, byte ptr [rdi]', '179b369 0fb64701 movzx eax, byte ptr [rdi + 1]', '179b36d 04d0 add al, 0xd0', '179b36f 0fb65702 movzx edx, byte ptr [rdi + 2]', '179b373 80c2d0 add dl, 0xd0', '179b376 8d71c6 lea esi, [rcx - 0x3a]', '179b379 4080fef7 cmp sil, 0xf7', '179b37d 400f92c6 setb sil', '179b381 3c0a cmp al, 0xa', '179b383 400f93c7 setae dil', '179b387 80fa0a cmp dl, 0xa', '179b38a 410f93c0 setae r8b', '179b38e 4108f8 or r8b, dil', '179b391 4108f0 or r8b, sil', '179b394 7403 je 0x179b399', '179b396 31c0 xor eax, eax', '179b398 c3 ret', '179b399 0fb6d2 movzx edx, dl', '179b39c 80c1d0 add cl, 0xd0', '179b39f 0fb6c9 movzx ecx, cl', '179b3a2 6bc964 imul ecx, ecx, 0x64', '179b3a5 0fb6c0 movzx eax, al', '179b3a8 01c0 add eax, eax', '179b3aa 8d0480 lea eax, [rax + rax*4]', '179b3ad 0fb6c0 movzx eax, al', '179b3b0 01c8 add eax, ecx', '179b3b2 01d0 add eax, edx', '179b3b4 c3 ret', "decoded names [b':status', b':scheme', b':method']", 'rustc 1.95.0 (59807616e 2026-04-14)', 'lib.rs sha256 4d7ab8794febf40a2c4ad1806e9536ff3c9ea4841e3883ca12fe21cecc8e288e', 'PASS 4608 name cases, 1000 decimal cases, 65 output bytes per case', 'target leaf 4883fe0375300fb60f0fb6470104d00fb6570280c2d08d71c64080fef7400f92c63c0a400f93c780fa0a410f93c04108f84108f0740331c0c30fb6d280c1d00fb6c96bc9640fb6c001c08d04800fb6c001c801d0c3', 'rustc leaf 31c04883fe0375540fb6370fb657010fb64f028d7ecf4080ff09400f93c7448d42d04180f80a410f93c04108f880c1d080f90a400f93c74408c775204080c6d0400fb6c66bc0640fb6d201d28d149280c2200fb6d201c20fb6c101d0c3', 'raw lengths 85 93 equal False']

def offline_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_TXT_EXACT else 'offline.txt'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_txt_exact_mismatch(open(_exact_dir / 'offline.txt').read().splitlines()):
    raise AssertionError('offline.txt exact mismatch')


if not __debug__:
    raise RuntimeError("verification requires assertions")

target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
stream = target.open("rb")
elf = ELFFile(stream)


def read(section, va, count):
    sec = elf.get_section_by_name(section)
    offset = va - sec["sh_addr"]
    assert 0 <= offset <= sec["sh_size"] - count
    stream.seek(sec["sh_offset"] + offset)
    return stream.read(count)


def body(fde, cie, start, end, expected):
    size, back, delta, extent = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
    assert size >= 12 and fde + 4 - back == cie
    assert read(".eh_frame", cie + 4, 4) == bytes(4)
    assert fde + 8 + delta == start and start + extent == end
    code = read(".text", start, extent)
    assert hashlib.sha256(code).hexdigest() == expected
    ins = {i.address: i for i in decoder.disasm(code, start)}
    assert sum(i.size for i in ins.values()) == extent
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in ins
    print(f"FDE {fde:#x} CIE {cie:#x} [{start:#x},{end:#x}) {extent} bytes", expected)
    return ins


caller = body(0x108281C, 0x103D604, 0x17985C0, 0x1798AD5,
              "bf8325e0129032482c81212bdfd6da4be4850c5a521a170e5510a10919fccea9")
leaf = body(0xCD0138, 0xCA6ED8, 0x179B360, 0x179B3B5,
            "90c7bd6c996890a0c04b23ee47ff7aa6bdb911997e320fdb6989e741a090abca")
base = 0x1790000


def at(offset):
    return caller[base + offset]


lea = at(0x85FF)
table = lea.address + lea.size + lea.operands[1].mem.disp
assert table == 0x486238


def dispatch(raw):
    destinations = [table + d for d in struct.unpack("<6i", raw)]
    assert all(x in caller for x in destinations)
    if destinations[7 - 5] != base + 0x87CC:
        raise ValueError("length seven routed away from name checks")
    return destinations


raw = read(".rodata", table, 24)
print("table", hex(table), raw.hex(), [hex(x) for x in dispatch(raw)])
try:
    dispatch(raw[:8] + raw[4:8] + raw[12:])
except ValueError as error:
    print("control substituted length-six destination:", error)
else:
    raise AssertionError("corrupt table accepted")

call = at(0x89A6)
assert call.mnemonic == "call" and call.operands[0].imm == min(leaf)
assert at(0x89AB).op_str == "ax, ax"
assert at(0x89AE).mnemonic == "je" and at(0x89AE).operands[0].imm == base + 0x869D
for start, end in [(0x85CE, 0x860F), (0x87CC, 0x8814), (0x896C, 0x89D7),
                   (0x869D, 0x86C0), (0x8A16, 0x8A58), (0xB360, 0xB3B5)]:
    for addr, ins in (leaf if start == 0xB360 else caller).items():
        if start <= addr - base < end:
            print(f"{addr:x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}".rstrip())


def immediate(offset, op="cmp"):
    ins = at(offset)
    assert ins.mnemonic == op and ins.operands[1].type == cs.CS_OP_IMM
    return ins.operands[1].imm


def name(*offsets):
    return bytes(immediate(i) for i in (0x85E8, *offsets))


names = [name(0x87D0, 0x8975, 0x897E, 0x8988, 0x8992, 0x8998),
         name(0x87D0, 0x8970, 0x89BF, 0x89C5, 0x89CB, 0x89D1),
         name(0x87D9, 0x87E2, 0x87EC, 0x87F6, 0x8800, 0x880A)]
assert names == [b":status", b":scheme", b":method"]
print("decoded names", names)
valid_tag, bad_value, error_tag, bad_name, name_tag = [
    immediate(off, "mov") for off in (0x89B8, 0x869D, 0x86A1, 0x8A16, 0x8A1A)]
assert at(0x89B4).op_str == "word ptr [r14], ax"
assert error_tag == name_tag

# Generate an independent Rust consumer with constants from the caller.
probe = """
use decimal::{seven_byte_header, SevenByteHeader::*};
fn main() {
    let [status, scheme, method] = NAMES;
    for original in [status, scheme, method] {
        for index in 1..7 {
            for byte in 0..=255 {
                let mut n = original;
                n[index] = byte;
                let result = seven_byte_header(&n, b"200").unwrap();
                let expected = if n == status { Status(200) }
                    else if n == scheme { Scheme }
                    else if n == method { Method }
                    else { UnknownName };
                assert_eq!(result, expected);
                let mut out = [0xa5; 65];
                result.write_fields(&mut out);
                let mut want = [0xa5; 65];
                if n == status { want[0] = 200; want[1] = 0; want[64] = VALID; }
                else if n != scheme && n != method { want[0] = BADNAME; want[64] = ERROR; }
                assert_eq!(out, want);
            }
        }
    }
    for v in 0..1000u16 {
        let mut out = [0xa5; 65];
        seven_byte_header(&status, format!("{v:03}").as_bytes()).unwrap().write_fields(&mut out);
        let mut want = [0xa5; 65];
        if v < 100 { want[0] = BADVALUE; want[64] = ERROR; }
        else { want[..2].copy_from_slice(&v.to_le_bytes()); want[64] = VALID; }
        assert_eq!(out, want);
    }
}
"""
probe = probe.replace("NAMES", str([list(n) for n in names]))
for key, val in zip(["VALID", "BADVALUE", "ERROR", "BADNAME"],
                    [valid_tag, bad_value, error_tag, bad_name]):
    probe = probe.replace(key, str(val))
rust = ["rustc", "+1.95.0", "--edition=2024", "-O"]
print(subprocess.check_output(rust[:2] + ["-V"], text=True).strip())
Path("work").mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    lib = root / "libdecimal.rlib"
    src = Path("src/node115-three-digit-decimal/lib.rs")
    print("lib.rs sha256", hashlib.sha256(src.read_bytes()).hexdigest())
    subprocess.run(rust + ["--crate-type=rlib", "--crate-name=decimal", src, "-o", lib], check=True)
    test = root / "probe.rs"
    test.write_text(probe)
    exe = root / "probe"
    subprocess.run(rust + [test, "--extern", f"decimal={lib}", "-o", exe], check=True)
    subprocess.run([exe], check=True)
print("PASS 4608 name cases, 1000 decimal cases, 65 output bytes per case")

# Keep the independent implementation's negative compiler comparison.
with tempfile.TemporaryDirectory(dir="work") as tmp:
    obj = Path(tmp) / "decimal.o"
    subprocess.run(rust + ["--crate-type=lib", "--emit=obj", src, "-o", obj], check=True)
    with obj.open("rb") as data:
        [compiled] = [s.data() for s in ELFFile(data).iter_sections()
                      if s.name.startswith(".text.") and "parse_three_digit_ascii" in s.name]
    original = read(".text", min(leaf), 85)
    print("target leaf", original.hex())
    print("rustc leaf", compiled.hex())
    print("raw lengths", len(original), len(compiled), "equal", original == compiled)
