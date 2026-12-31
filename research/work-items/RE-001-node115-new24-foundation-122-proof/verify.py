# SPDX-License-Identifier: MIT
"""Static London slice vs the real chainspec crate. Run from the repository root."""
import hashlib
import json
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_OP_IMM
from capstone.x86_const import X86_REG_RSP, X86_OP_MEM
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
import x86_115 as x

EXPECTED_OFFLINE_LOG_EXACT = ['node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'FDE 0x5bcc7b0 0x5bcc8c2 65 instructions', 'FDE 0x5bccf90 0x5bcd9e5 387 instructions', 'FDE 0x5bcd9f0 0x5bce4c1 593 instructions', 'registered builder source fb0fb3f5cbd37f107c87929c506cdaa2461928ebac4b1216179a1c7cf2598581 target 50c44c3e8afd748e4ed9e51360f6d6351a825a5765afd560d16aeb59acf6a2f9', 'raw differences 102 84 85 86 87 168 169 170 360 361 362 363 421 422 423 473 474 475 516 517 518 999 1000 1001 1153 1154 1155 1156 1168 1169 1170 1171 1203 1204 1205 1206 1219 1220 1221 1222 1282 1283 1284 1446 1447 2221 2222 2264 2265 2301 2302 2303 2314 2315 2354 2355 2356 2357 2361 2362 2363 2372 2373 2374 2381 2382 2383 2384 2388 2389 2390 2399 2400 2401 2441 2442 2443 2454 2455 2465 2466 2467 2516 2517 2534 2535 2542 2543 2555 2556 2598 2599 2600 2619 2620 2627 2628 2635 2636 2637 2641 2642 2643', 'builder object +471 ff1500000000 R_X86_64_GOTPCREL +473 chainspec_make_genesis_header -4', 'London id 11, key 0x45a592 memcmp GLOB_DAT 0x64dfb50 builder RELATIVE 0x64ec230 -> 0x5bcd9f0', '0x5bcc84e 48c744240800000000 mov qword ptr [rsp + 8], 0', '0x5bcc857 48c7042402000000 mov qword ptr [rsp], 2', '0x5bcc85f 4889e2 mov rdx, rsp', '0x5bcc862 be0b000000 mov esi, 0xb', '0x5bcc867 e834890000 call 0x5bd51a0', '0x5bcd154 488dbc2400040000 lea rdi, [rsp + 0x400]', '0x5bcd15c 488db424a00f0000 lea rsi, [rsp + 0xfa0]', '0x5bcd164 4c89f2 mov rdx, r14', '0x5bcd167 ff15c3f09100 call qword ptr [rip + 0x91f0c3]', '0x5bcda2b 4c8d2560cb88fa lea r12, [rip - 0x57734a0]', '0x5bcda73 4883ed06 sub rbp, 6', '0x5bcda77 b806000000 mov eax, 6', '0x5bcda7c 480f43d0 cmovae rdx, rax', '0x5bcda80 48f7dd neg rbp', '0x5bcda83 4c89e7 mov rdi, r12', '0x5bcda86 ff15c4209100 call qword ptr [rip + 0x9120c4]', '0x5bcdab4 85c0 test eax, eax', '0x5bcdab6 7433 je 0x5bcdaeb', '0x5bcdaeb 4d8b45f0 mov r8, qword ptr [r13 - 0x10]', '0x5bcdaef 49837d0000 cmp qword ptr [r13], 0', '0x5bcdaf4 0f94c0 sete al', '0x5bcdaf7 49837df800 cmp qword ptr [r13 - 8], 0', '0x5bcdafc 0f94c1 sete cl', '0x5bcdaff 488b5c2428 mov rbx, qword ptr [rsp + 0x28]', '0x5bcdb04 488b7c2430 mov rdi, qword ptr [rsp + 0x30]', '0x5bcdb09 488b542410 mov rdx, qword ptr [rsp + 0x10]', '0x5bcdb0e eb09 jmp 0x5bcdb19', '0x5bcdb10 4889f3 mov rbx, rsi', '0x5bcdb13 41b806000000 mov r8d, 6', '0x5bcdb19 4983f806 cmp r8, 6', '0x5bcdb1d be05000000 mov esi, 5', '0x5bcdb22 490f45f0 cmovne rsi, r8', '0x5bcdb26 4883ee02 sub rsi, 2', '0x5bcdb2a 41b801000000 mov r8d, 1', '0x5bcdb30 4c0f43c6 cmovae r8, rsi', '0x5bcdb34 4983f801 cmp r8, 1', '0x5bcdb38 0f841e010000 je 0x5bcdc5c', '0x5bcdb3e 4d85c0 test r8, r8', '0x5bcdb41 0f851d010000 jne 0x5bcdc64', '0x5bcdb47 f6c101 test cl, 1', '0x5bcdb4a 0f8414010000 je 0x5bcdc64', '0x5bcdb50 b801000000 mov eax, 1', '0x5bcdb55 4889442458 mov qword ptr [rsp + 0x58], rax', '0x5bcdb5a b800ca9a3b mov eax, 0x3b9aca00', '0x5bcdb5f 4889442468 mov qword ptr [rsp + 0x68], rax', '0x5bcdb64 f60301 test byte ptr [rbx], 1', '0x5bcdb67 7409 je 0x5bcdb72', '0x5bcdb69 488b4310 mov rax, qword ptr [rbx + 0x10]', '0x5bcdb6d 4889442468 mov qword ptr [rsp + 0x68], rax', '0x5bcdc5c a801 test al, 1', '0x5bcdc5e 0f85ecfeffff jne 0x5bcdb50', '0x5bcdc64 48c744245800000000 mov qword ptr [rsp + 0x58], 0', '0x5bce24c 488b442478 mov rax, qword ptr [rsp + 0x78]', '0x5bce3c8 488b4c2458 mov rcx, qword ptr [rsp + 0x58]', '0x5bce3cd 488908 mov qword ptr [rax], rcx', '0x5bce3d0 488b4c2468 mov rcx, qword ptr [rsp + 0x68]', '0x5bce3d5 48894808 mov qword ptr [rax + 8], rcx', 'lookup None => None None None None None None None', 'lookup (5,) => None None None None None None None', 'lookup (4, 0) => None None None None None None None', 'lookup (2, 0) => 1000000000 0 17 18446744073709551615 0 42 18446744073709551615', 'lookup (2, 1) => None None None None None None None', 'lookup (2, 18446744073709551615) => None None None None None None None', 'lookup (0, 0, 0, 42, 0, 0, 0) => 1000000000 0 17 18446744073709551615 0 42 18446744073709551615', 'lookup (0, 0, 1, 42, 0, 0, 0) => None None None None None None None', 'lookup (1, 1, 0, 42, 0, 0, 0) => 1000000000 0 17 18446744073709551615 0 42 18446744073709551615', 'lookup (1, 0, 1, 42, 0, 0, 0) => None None None None None None None', 'REJECT single-byte corrupt key London -> Londom: Some(17) -> None', 'rustc 1.95.0 (59807616e 2026-04-14)', 'base 84c07cf585043fdc51754d1412208957bdf2e7dfe5700fa1e3e6f60c545a22c7 checked 40 header mismatches 24', 'fixed 804eb9f8e1d62f5dd23af3826eba8549d9da2b026aa85b517395c0fe43a4f51e checked 70 header mismatches 0']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
sha = lambda data: hashlib.sha256(data).hexdigest()
blob = x.BINARY.read_bytes()
assert sha(blob) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(blob))
image = x.Image(blob)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def read(va, n):
    off = image.offset(va)
    return blob[off:off+n]


def fde(start, end):
    assert image.exact_fde(start) == (start, end)
    rows = {i.address: i for i in md.disasm(read(start, end-start), start)}
    assert sum(i.size for i in rows.values()) == end-start
    for i in rows.values():
        if i.group(CS_GRP_JUMP):
            assert i.operands[0].type == CS_OP_IMM and i.operands[0].imm in rows
    print("FDE", hex(start), hex(end), len(rows), "instructions")
    return rows


insert = fde(0x5bcc7b0, 0x5bcc8c2)
builder = fde(0x5bccf90, 0x5bcd9e5)
body = fde(0x5bcd9f0, 0x5bce4c1)
window, = json.loads(Path("research/byte-windows/evm-i11388-chainspec-builder.json").read_text())["windows"]
src = window["source"]
ref = Path(src["path"]).read_bytes()[src["offset"]:][:src["length"]]
target = read(min(builder), 2645)
assert len(ref) == len(target) and sha(ref) == src["body_sha256"]
assert sha(target) == window["target_body_sha256"]
relocs = json.loads(Path(window["evidence"]).read_text())["records"][0]["relocations"]
diff = [j for j, pair in enumerate(zip(ref, target)) if pair[0] != pair[1]]
assert set(diff) <= {r["offset"]+j for r in relocs for j in range(4)}
print("registered builder source", sha(ref), "target", sha(target))
print("raw differences", len(diff), *diff)
r, = [r for r in relocs if r["offset"] == 473]
assert (r["kind"], r["symbol"], r["addend"]) == (9, "chainspec_make_genesis_header", -4)
print("builder object +471", ref[471:477].hex(), "R_X86_64_GOTPCREL +473 chainspec_make_genesis_header -4")


def rip(i):
    return i.address + i.size + i.disp


call = builder[0x5bcd167]
cmp_slot = rip(body[0x5bcda86])
assert call.mnemonic == "call" and rip(call) == 0x64ec230 and cmp_slot == 0x64dfb50
links = {a: (k, v, s) for a, k, v, s in image.relocations() if a in (rip(call), cmp_slot, 0x64be9c8+11*8)}
assert links[rip(call)][:2] == (8, min(body))
with x.BINARY.open("rb") as stream:
    symbols = ELFFile(stream).get_section_by_name(".dynsym")
    assert links[cmp_slot][0] == 6 and symbols.get_symbol(links[cmp_slot][2]).name == "memcmp"
assert insert[0x5bcc867].operands[0].imm == 0x5bd51a0
assert insert[0x5bcc862].operands[1].imm == 11
block_zero = tuple(insert[pc].operands[1].imm for pc in (0x5bcc857, 0x5bcc84e))
assert block_zero == (2, 0)
key = rip(body[0x5bcda2b])
assert read(key, 6) == b"London" and read(0x940c50+11*8, 8) == (6).to_bytes(8, "little")
assert read(links[0x64be9c8+11*8][1], 6) == b"London"
print("London id 11, key", hex(key), "memcmp GLOB_DAT", hex(cmp_slot), "builder RELATIVE", hex(rip(call)), "->", hex(min(body)))
for rows, start, stop in [(insert, 0x5bcc84e, 0x5bcc86c), (builder, 0x5bcd154, 0x5bcd16d),
                          (body, 0x5bcda2b, 0x5bcda32), (body, 0x5bcda73, 0x5bcda8c),
                          (body, 0x5bcdab4, 0x5bcdab8), (body, 0x5bcdaeb, 0x5bcdb72), (body, 0x5bcdc5c, 0x5bcdc6d),
                          (body, 0x5bce24c, 0x5bce251), (body, 0x5bce3c8, 0x5bce3d9)]:
    for pc, i in rows.items():
        if start <= pc < stop:
            print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)


# Check direct stack references across the slice discontinuity, including vector overlaps.
for pc, ins in body.items():
    if 0x5bcdb7b <= pc < 0x5bce3c8 and pc not in (0x5bcdc64, 0x5bce24c):
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RSP:
                for slot in (0x58, 0x68, 0x78):
                    assert op.mem.disp + op.size <= slot or op.mem.disp >= slot + 8
    if 0x5bce251 <= pc < 0x5bce3c8:
        assert all(ins.reg_name(reg) not in ("rax", "eax", "ax", "al", "ah")
                   for reg in ins.regs_access()[1])


def compare(m):
    n = m.regs[x.RDX]
    a, b = [m.memory.bytes_at(m.regs[j], n) for j in (x.RDI, x.RSI)]
    assert a == b"London"
    m.regs[x.RAX] = ((a > b) - (a < b)) & 0xffffffff


m = x.Machine(image)
mem = m.memory
mem.statics[cmp_slot] = cmp_slot
m.slots[cmp_slot] = compare
out, genesis, forks, leaf, name = [x.HEAP_BASE + j*1024 for j in range(5)]


def step(pc):
    if pc not in m.cache:
        m.cache[pc] = x.decode(m.read_code, pc)
    ins = m.cache[pc]
    assert ins.size == body[pc].size
    return m.step(ins)


def header(condition, fee, label=b"London"):
    mem.reset(6000)
    mem.write(genesis, 16, int(fee is not None))
    if fee is not None:
        mem.write(genesis+16, 16, fee)
    mem.write(forks+24, 8, leaf if condition else 0)
    mem.write(forks+32, 8, 0)
    if condition:
        mem.put_bytes(name, label)
        mem.write(leaf, 8, name)
        mem.write(leaf+8, 8, len(label))
        mem.write(leaf+0x322, 2, 1)
        for j, word in enumerate(condition):
            mem.write(leaf+0xb8+8*j, 8, word)
    m.regs = [x.POISON]*16
    m.regs[x.RSP] = x.STACK_TOP-0x108
    m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX] = out, genesis, forks
    pc = min(body)
    for _ in range(150):
        if pc in (0x5bcdb7b, 0x5bcdc76):
            break
        pc = step(pc)
    else:
        raise AssertionError("London exit not reached")
    # Skip unrelated header fields and helpers. Reload sret and project fee stores.
    assert step(0x5bce24c) == 0x5bce251 and m.regs[x.RAX] == out
    pc = 0x5bce3c8
    while pc != 0x5bce3d9:
        pc = step(pc)
    tag = mem.read(out, 8)
    assert tag in (0, 1)
    return mem.read(out+8, 8) if tag else None


maximum = 2**64-1
fees = [None, 0, 17, maximum, maximum+1, maximum+43, 2**128-1]
conditions = [None, (5,), (4, 0), block_zero, (2, 1), (2, maximum),
              (0, 0, 0, 42, 0, 0, 0), (0, 0, 1, 42, 0, 0, 0),
              (1, 1, 0, 42, 0, 0, 0), (1, 0, 1, 42, 0, 0, 0)]
expected = []
for condition in conditions:
    values = [header(condition, fee) for fee in fees]
    print("lookup", condition, "=>", *values)
    expected.extend(zip(fees, values))
assert header((2, 0), 17) == 17 and header((2, 0), 17, b"Londom") is None
print("REJECT single-byte corrupt key London -> Londom: Some(17) -> None")


def option(n):
    return "None" if n is None else f"Some({n})"


def check(crate, path, before):
    source = sha((crate / "src/spec.rs").read_bytes())
    build = path / "target"
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "-j2", "--quiet",
                    "--manifest-path", crate / "Cargo.toml", "--target-dir", build], check=True)
    exe = path / "cases"
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", packet / "cases.rs",
                    "-L", f"dependency={build}/debug/deps", "--extern",
                    f"reth_chainspec={build}/debug/libreth_chainspec.rlib", "-o", exe], check=True)
    lines = subprocess.check_output([exe], text=True).splitlines()
    assert len(lines) == len(expected) == 70
    checked = failures = 0
    for (fee, value), line in zip(expected, lines):
        if before and fee is not None and fee > maximum:
            continue  # not representable by the old public API
        original, actual = line.split()
        assert original == option(fee)
        checked += 1
        failures += actual != option(value)
    print("base" if before else "fixed", source, "checked", checked, "header mismatches", failures)
    assert failures == (24 if before else 0)


print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
current = Path("src/reth-chainspec")
with tempfile.TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    old = root / "old/reth-chainspec"
    shutil.copytree(current / "src", old / "src")
    for filename in ("Cargo.toml", "Cargo.lock"):
        shutil.copyfile(current / filename, old / filename)
    (old.parent / "reth-ethereum-forks").symlink_to(Path("src/reth-ethereum-forks").resolve())
    base = subprocess.check_output(["git", "cat-file", "blob", "d0c15854a102748553b6effbb7a35ab5e21067e9"])
    assert sha(base) == "84c07cf585043fdc51754d1412208957bdf2e7dfe5700fa1e3e6f60c545a22c7"
    (old / "src/spec.rs").write_bytes(base)
    check(old, old.parent, True)
    check(current, root, False)
