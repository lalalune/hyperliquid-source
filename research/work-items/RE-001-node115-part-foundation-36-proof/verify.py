"""Static RE-001 comparison. Run from the repository root."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from subprocess import check_output
from tempfile import TemporaryDirectory
import platform

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

EXPECTED_OFFLINE_TXT_EXACT = ['RE-001 #3906 x86_64 Linux 3.12.3 capstone 5.0.7 pyelftools 0.32', 'rustc 1.95.0 (59807616e 2026-04-14)', 'artifacts/node/115/hl-node a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'FDE 0xd0092c CIE 0xca6ed8 [0x232b1b0,0x232b209) 89', '232b1b0 4889f8 mov rax, rdi', '232b1b3 833e01 cmp dword ptr [rsi], 1', '232b1b6 751b jne 0x232b1d3', '232b1b8 488b4e20 mov rcx, qword ptr [rsi + 0x20]', '232b1bc 4883f9ff cmp rcx, -1', '232b1c0 7443 je 0x232b205', '232b1c2 488b5608 mov rdx, qword ptr [rsi + 8]', '232b1c6 488d7901 lea rdi, [rcx + 1]', '232b1ca 48897e20 mov qword ptr [rsi + 0x20], rdi', '232b1ce 4839d1 cmp rcx, rdx', '232b1d1 7332 jae 0x232b205', '232b1d3 488b4e18 mov rcx, qword ptr [rsi + 0x18]', '232b1d7 4885c9 test rcx, rcx', '232b1da 741d je 0x232b1f9', '232b1dc 488b5610 mov rdx, qword ptr [rsi + 0x10]', '232b1e0 0fb63a movzx edi, byte ptr [rdx]', '232b1e3 48ffc2 inc rdx', '232b1e6 48ffc9 dec rcx', '232b1e9 48895610 mov qword ptr [rsi + 0x10], rdx', '232b1ed 48894e18 mov qword ptr [rsi + 0x18], rcx', '232b1f1 40887801 mov byte ptr [rax + 1], dil', '232b1f5 c60012 mov byte ptr [rax], 0x12', '232b1f8 c3 ret', '232b1f9 c60000 mov byte ptr [rax], 0', '232b1fc 48c7400801000000 mov qword ptr [rax + 8], 1', '232b204 c3 ret', '232b205 c60002 mov byte ptr [rax], 2', '232b208 c3 ret', 'src/node115-gated-byte-consume/lib.rs 9fa12e174439bc75c21ef961add4b57ac12cff3a124a749479c220ac85fc4eba', 'rustc +1.95.0 --crate-name node115_gated_byte_consume --edition 2024 --crate-type lib -O --emit=obj src/node115-gated-byte-consume/lib.rs -o <temp>/reader.o', '_ZN26node115_gated_byte_consume7consume17h6ffff011ed30cfc6E 4889f8833e01751b488b4e204883f9ff7443488b5608488d790148897e204839d17332488b4e184885c9741d488b56100fb63a48ffc248ffc94889561048894e1840887801c60012c3c6000048c7400801000000c3c60002c3', 'raw equal 89 716eedaeb2a8cd14cdb94de654a1ce0d5fe1dc4462f05071163e7c50b1a062eb relocations=0 mask=none', 'FDE 0x1185874 CIE 0x103d604 [0x2b6aea0,0x2b6bae9) 3145', 'FDE 0x11b2f7c CIE 0x103d604 [0x2e37230,0x2e37358) 296', 'FDE 0xd009c8 CIE 0xca6ed8 [0x232bd60,0x232be87) 295', '2b6af16 e8a5ca1600 call 0x2cd79c0', '2b6af1b 440fb66c2440 movzx r13d, byte ptr [rsp + 0x40]', '2b6af21 4180fd12 cmp r13b, 0x12', '2b6af25 0f85e2000000 jne 0x2b6b00d', '2b6af2b 448b442444 mov r8d, dword ptr [rsp + 0x44]', '2b6af30 4983f806 cmp r8, 6', '2b6af34 0f87b6020000 ja 0x2b6b1f0', '2b6af3a 488d05639ca9fd lea rax, [rip - 0x256639d]', '2b6af41 4a630c80 movsxd rcx, dword ptr [rax + r8*4]', '2b6af45 4801c1 add rcx, rax', '2b6af48 ffe1 jmp rcx', 'table 0x604ba4 0x2b6af4a 0x2b6b20c 0x2b6b104 0x2b6b1b2 0x2b6b06d 0x2b6b2c9 0x2b6b30f', '2b6af4a 488d155f027cff lea rdx, [rip - 0x83fda1]', '2b6af51 488d7c2440 lea rdi, [rsp + 0x40]', '2b6af56 4c89f6 mov rsi, r14', '2b6af59 e8020e7cff call 0x232bd60', '2b6af5e 440fb66c2440 movzx r13d, byte ptr [rsp + 0x40]', '2b6af64 4180fd12 cmp r13b, 0x12', '2b6af68 0f859f000000 jne 0x2b6b00d', '2e37285 488d15243f4fff lea rdx, [rip - 0xb0c0dc]', '2e3728c 488d7c2430 lea rdi, [rsp + 0x30]', '2e37291 4c89f6 mov rsi, r14', '2e37294 e8c74a4fff call 0x232bd60', '2e37299 0fb6442430 movzx eax, byte ptr [rsp + 0x30]', '2e3729e 3c12 cmp al, 0x12', '2e372a0 754c jne 0x2e372ee', '232bd79 e842bd9a00 call 0x2cd7ac0', 'rejected raw body differs', 'rejected invalid dispatch', 'cargo +1.95.0 test --manifest-path src/node115-gated-byte-consume/Cargo.toml --locked --offline -- --test-threads=1', '', 'running 8 tests', 'test tests::counter_overflow_rejects_without_mutating_state ... ok', 'test tests::empty_input_preserves_increment_then_reports_one_additional_byte ... ok', 'test tests::mode_one_accepts_old_count_below_limit_and_consumes ... ok', 'test tests::mode_zero_consumes_without_charging_even_at_counter_max ... ok', 'test tests::old_count_equal_to_limit_rejects_after_storing_increment ... ok', 'test tests::other_modes_leave_counter_unchanged_and_empty_path_writes_need_one ... ok', 'test tests::reused_output_retains_inactive_fields_across_all_three_tags ... ok', 'test tests::zero_limit_rejects_after_increment_even_when_input_is_empty ... ok', '', 'test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s', '', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', 'cargo +1.95.0 test --manifest-path src/node115-gated-byte-consume/Cargo.toml --locked --offline --release -- --test-threads=1', '', 'running 8 tests', 'test tests::counter_overflow_rejects_without_mutating_state ... ok', 'test tests::empty_input_preserves_increment_then_reports_one_additional_byte ... ok', 'test tests::mode_one_accepts_old_count_below_limit_and_consumes ... ok', 'test tests::mode_zero_consumes_without_charging_even_at_counter_max ... ok', 'test tests::old_count_equal_to_limit_rejects_after_storing_increment ... ok', 'test tests::other_modes_leave_counter_unchanged_and_empty_path_writes_need_one ... ok', 'test tests::reused_output_retains_inactive_fields_across_all_three_tags ... ok', 'test tests::zero_limit_rejects_after_increment_even_when_input_is_empty ... ok', '', 'test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.08s', '', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def offline_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_TXT_EXACT else 'offline.txt'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_txt_exact_mismatch(open(_exact_dir / 'offline.txt').read().splitlines()):
    raise AssertionError('offline.txt exact mismatch')


if not __debug__:
    raise RuntimeError("assertions required")

digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
source = Path("src/node115-gated-byte-consume/lib.rs")
target = Path("artifacts/node/115/hl-node")
leaf, vector = 0x232b1b0, 0x232bd60
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def compare(body, compiled):
    if body != compiled:
        raise ValueError("raw body differs")


def decode(data, va):
    ins = {i.address: i for i in md.disasm(data, va)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def fde(addr, start, end, cie):
    length, back, delta, size = unpack_from("<IIiI", frames, addr - base)
    assert 12 <= length <= len(frames) - (addr - base) - 4
    assert addr + 4 - back == cie
    aug = frames[cie - base + 4:cie - base + 25]
    assert aug.startswith(bytes(4) + b"\x01z")
    assert aug[12 if cie == 0xca6ed8 else 20] == 0x1b
    assert (addr + 8 + delta, size) == (start, end - start)
    print(f"FDE {addr:#x} CIE {cie:#x} [{start:#x},{end:#x}) {size}")
    return decode(code[start - va:end - va], start)


def check_leaf(ins):
    pending, seen, returns = [leaf], set(), set()
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.mnemonic == "ret":
            returns.add(pc)
            continue
        assert not i.group(cs.CS_GRP_CALL)
        if i.group(cs.CS_GRP_JUMP):
            assert i.mnemonic in ("jne", "je", "jae")
            pending.append(i.operands[0].imm)
        pending.append(pc + i.size)
    assert seen == ins.keys() and len(seen) == 28
    assert returns == {0x232b1f8, 0x232b204, 0x232b208}
    for i in ins.values():
        show(i)


def check_dispatch(data):
    slots = [table + x for x in unpack_from("<7i", data)]
    if slots[0] != 0x2b6af4a or not all(x in caller for x in slots):
        raise ValueError("invalid dispatch")
    print("table", hex(table), *map(hex, slots))


def xref(ins, pc):
    i = ins[pc]
    assert i.mnemonic == "lea" and i.op_str.startswith("rdx, [rip")
    assert pc + i.size + i.disp == leaf
    for name in ("lea", "lea", "mov", "call", "movzx", "cmp", "jne"):
        i = ins[pc]
        assert i.mnemonic == name
        if name == "call":
            assert i.operands[0].imm == vector
        elif name == "cmp":
            assert i.operands[1].imm == 0x12
        elif name == "jne":
            assert i.operands[0].imm in ins
        show(i)
        pc += i.size


print("RE-001 #3906", platform.machine(), platform.system(), platform.python_version(),
      "capstone", cs.__version__, "pyelftools", elftools.__version__)
print(check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
with target.open("rb") as f:
    assert sha256(f.read()).hexdigest() == digest
    print(target, digest)
    f.seek(0)
    elf = ELFFile(f)
    text = elf.get_section_by_name(".text")
    va, code = text["sh_addr"], text.data()
    eh = elf.get_section_by_name(".eh_frame")
    base, frames = eh["sh_addr"], eh.data()
    table = 0x604ba4
    f.seek(next(elf.address_offsets(table, 28)))
    data = f.read(28)

body = code[leaf - va:leaf - va + 89]
check_leaf(fde(0xd0092c, leaf, 0x232b209, 0xca6ed8))
print(source, sha256(source.read_bytes()).hexdigest())
with TemporaryDirectory(dir="work") as tmp:
    obj = Path(tmp) / "reader.o"
    cmd = ["rustc", "+1.95.0", "--crate-name", "node115_gated_byte_consume",
           "--edition", "2024", "--crate-type", "lib", "-O", "--emit=obj", str(source)]
    print(*cmd, "-o <temp>/reader.o")
    check_output(cmd + ["-o", str(obj)])
    with obj.open("rb") as f:
        objelf = ELFFile(f)
        sym, = [s for s in objelf.get_section_by_name(".symtab").iter_symbols()
                if "7consume17h" in s.name and s["st_info"]["type"] == "STT_FUNC"]
        idx = sym["st_shndx"]
        assert not any(s["sh_type"] in ("SHT_REL", "SHT_RELA") and s["sh_info"] == idx
                       for s in objelf.iter_sections())
        compiled = objelf.get_section(idx).data()
        assert sym["st_value"] == 0 and sym["st_size"] == len(compiled)
        print(sym.name, compiled.hex())
compare(body, compiled)
print("raw equal", len(body), sha256(body).hexdigest(), "relocations=0 mask=none")
caller = fde(0x1185874, 0x2b6aea0, 0x2b6bae9, 0x103d604)
other = fde(0x11b2f7c, 0x2e37230, 0x2e37358, 0x103d604)
callee = fde(0xd009c8, vector, 0x232be87, 0xca6ed8)
for pc, i in caller.items():
    if 0x2b6af16 <= pc < 0x2b6af4a:
        show(i)
assert caller[0x2b6af30].op_str == "r8, 6"
assert caller[0x2b6af34].mnemonic == "ja"
assert 0x2b6af41 + caller[0x2b6af3a].disp == table
assert caller[0x2b6af41].op_str == "rcx, dword ptr [rax + r8*4]"
assert caller[0x2b6af45].op_str == "rcx, rax"
assert caller[0x2b6af48].op_str == "rcx"
check_dispatch(data)
xref(caller, 0x2b6af4a)
xref(other, 0x2e37285)
for i in callee.values():
    assert not any(i.reg_name(r) in ("rdx", "edx", "dx", "dh", "dl")
                   for r in i.regs_access()[0])
    if i.mnemonic == "call":
        assert i.operands[0].imm == 0x2cd7ac0
        show(i)
        break
    assert not i.group(cs.CS_GRP_JUMP)
else:
    raise AssertionError("missing inner call")
for fn, args in [(compare, (body[:33] + b"\x77" + body[34:], compiled)),
                 (check_dispatch, (data[4:8] + data[4:],))]:
    try:
        fn(*args)
    except ValueError as err:
        print("rejected", err)
    else:
        raise AssertionError("accepted corruption")
